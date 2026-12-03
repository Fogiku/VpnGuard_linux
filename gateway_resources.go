package main

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type byteUsage struct {
	Used  uint64 `json:"used"`
	Total uint64 `json:"total"`
}

type resourceUsage struct {
	CPU      *float64   `json:"cpu"`
	RAM      *byteUsage `json:"ram"`
	Disk     *byteUsage `json:"disk"`
	AICPU    *float64   `json:"aiCpu"`
	AIMemory *uint64    `json:"aiMemory"`
	AIState  string     `json:"aiState"`
}

type cpuSample struct {
	total, idle uint64
	cores       int
}

func readCPUSample(data string) cpuSample {
	var sample cpuSample
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "cpu" {
			if len(f) < 5 {
				return cpuSample{}
			}
			for i, v := range f[1:min(len(f), 9)] { // guest time is already included in user and nice.
				n, err := strconv.ParseUint(v, 10, 64)
				if err != nil {
					return cpuSample{}
				}
				sample.total += n
				if i == 3 || i == 4 {
					sample.idle += n
				}
			}
		} else if strings.HasPrefix(f[0], "cpu") {
			if _, err := strconv.Atoi(f[0][3:]); err == nil {
				sample.cores++
			}
		}
	}
	return sample
}

func counterValue(data, key string) (uint64, bool) {
	for data != "" {
		var line string
		line, data, _ = strings.Cut(data, "\n")
		line = strings.TrimLeft(line, " \t")
		if !strings.HasPrefix(line, key) {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == key {
			n, err := strconv.ParseUint(f[1], 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

func memoryUsage(data string) *byteUsage {
	total, ok := counterValue(data, "MemTotal:")
	available, has := counterValue(data, "MemAvailable:")
	if !ok || !has || total == 0 || available > total {
		return nil
	}
	return &byteUsage{(total - available) * 1024, total * 1024}
}

var resourceCache struct {
	sync.Mutex
	at    time.Time
	cpu   cpuSample
	group os.FileInfo
	usec  uint64
	usage resourceUsage
}

func gatewayResources() resourceUsage {
	if Sim {
		return resourceUsage{AIState: "Имитация"}
	}
	resourceCache.Lock()
	defer resourceCache.Unlock()
	now := time.Now()
	c := &resourceCache
	elapsed := now.Sub(c.at)
	if elapsed < time.Second {
		return c.usage
	}
	data, _ := os.ReadFile("/proc/stat")
	cpu := readCPUSample(string(data))
	mem, _ := os.ReadFile("/proc/meminfo")
	u := resourceUsage{RAM: memoryUsage(string(mem)), Disk: resourceDisk(DataDir), AIState: "Ожидание"}
	if elapsed < 15*time.Second && c.cpu.total > 0 && cpu.total > c.cpu.total && cpu.idle >= c.cpu.idle && cpu.cores == c.cpu.cores {
		total, idle := cpu.total-c.cpu.total, cpu.idle-c.cpu.idle
		if idle <= total {
			v := 100 * float64(total-idle) / float64(total)
			u.CPU = &v
		}
	}
	group := "/sys/fs/cgroup/system.slice/vpnguard-ollama.service"
	info, err := os.Stat(group)
	if os.IsNotExist(err) {
		group = "/sys/fs/cgroup/system.slice/ollama.service"
		info, _ = os.Stat(group)
	}
	var usec uint64
	if info != nil {
		data, _ := os.ReadFile(group + "/memory.current")
		if n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64); err == nil {
			u.AIMemory = &n
		}
		data, _ = os.ReadFile(group + "/cpu.stat")
		var ok bool
		usec, ok = counterValue(string(data), "usage_usec")
		if elapsed < 15*time.Second && ok && c.group != nil && os.SameFile(info, c.group) && usec >= c.usec && cpu.cores > 0 && cpu.cores == c.cpu.cores {
			v := min(100.0, 100*float64(usec-c.usec)/(float64(elapsed.Microseconds())*float64(cpu.cores)))
			u.AICPU = &v
		}
		if !ok {
			info = nil
		}
	}
	if aiModel() == "" {
		u.AIState = "Без модели"
	}
	if u.AICPU != nil && *u.AICPU >= 1 {
		u.AIState = "Ollama использует CPU"
	}
	for _, entry := range aiEntries() {
		if entry.Trigger == "Приоритет очереди" && entry.Finished == "" {
			u.AIState = "Оценка приоритета очереди"
			break
		}
	}
	aiSetup.Lock()
	if aiSetup.running {
		u.AIState = "Настройка"
	}
	aiSetup.Unlock()
	draftActivity.Lock()
	if draftActivity.running != "" {
		u.AIState = "Генерация"
	}
	draftActivity.Unlock()
	c.cpu, c.at, c.group, c.usec, c.usage = cpu, now, info, usec, u
	return u
}
