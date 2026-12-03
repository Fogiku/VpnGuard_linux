package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type processResource struct {
	PID     int      `json:"pid"`
	Name    string   `json:"name"`
	Service string   `json:"service"`
	CPU     *float64 `json:"cpu"`
	RSS     *uint64  `json:"rss"`
	Read    *float64 `json:"read"`
	Write   *float64 `json:"write"`
}
type processCounters struct {
	start, ticks uint64
	read, write  uint64
	io           bool
}

var processCache struct {
	sync.Mutex
	at       time.Time
	cpu      cpuSample
	previous map[int]processCounters
	rows     []processResource
}

func processResources() ([]processResource, error) {
	if Sim {
		return nil, errors.New("Данные процессов доступны на шлюзе Linux")
	}
	processCache.Lock()
	defer processCache.Unlock()
	now := time.Now()
	elapsed := now.Sub(processCache.at)
	if elapsed < 2*time.Second {
		return processCache.rows, nil
	}
	files, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	data, _ := os.ReadFile("/proc/stat")
	cpu := readCPUSample(string(data))
	current := make(map[int]processCounters)
	rows := make([]processResource, 0)
	for _, file := range files {
		pid, err := strconv.Atoi(file.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", file.Name())
		read := func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
		stat := read("stat")
		left, right := strings.IndexByte(stat, '('), strings.LastIndexByte(stat, ')')
		if left < 0 || right <= left {
			continue
		}
		fields := strings.Fields(stat[right+1:])
		if len(fields) < 22 {
			continue
		}
		user, e1 := strconv.ParseUint(fields[11], 10, 64)
		sys, e2 := strconv.ParseUint(fields[12], 10, 64)
		start, e3 := strconv.ParseUint(fields[19], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		c := processCounters{start: start, ticks: user + sys}
		row := processResource{PID: pid, Name: stat[left+1 : right]}
		if pages, err := strconv.ParseUint(fields[21], 10, 64); err == nil {
			rss := pages * uint64(os.Getpagesize())
			row.RSS = &rss
		}
		row.Service = processService(read("cgroup"))
		io := read("io")
		r, rok := counterValue(io, "read_bytes:")
		w, wok := counterValue(io, "write_bytes:")
		c.read, c.write, c.io = r, w, rok && wok
		old, ok := processCache.previous[pid]
		if ok && c.start == old.start && elapsed < 15*time.Second {
			if cpu.total > processCache.cpu.total && cpu.cores == processCache.cpu.cores && c.ticks >= old.ticks {
				v := 100 * float64(c.ticks-old.ticks) / float64(cpu.total-processCache.cpu.total)
				row.CPU = &v
			}
			if c.io && old.io && r >= old.read && w >= old.write {
				rd := float64(r-old.read) / elapsed.Seconds()
				wr := float64(w-old.write) / elapsed.Seconds()
				row.Read = &rd
				row.Write = &wr
			}
		}
		current[pid] = c
		rows = append(rows, row)
	}
	processCache.at, processCache.cpu, processCache.previous, processCache.rows = now, cpu, current, rows
	return rows, nil
}

// Prefer the systemd hierarchy on hosts with multiple cgroup controllers.
func processService(data string) string {
	for _, line := range strings.Split(data, "\n") {
		hierarchy := strings.SplitN(line, ":", 3)
		if len(hierarchy) != 3 || (hierarchy[1] != "" && hierarchy[1] != "name=systemd") {
			continue
		}
		parts := strings.Split(hierarchy[2], "/")
		for i := len(parts) - 1; i >= 0; i-- {
			if strings.HasSuffix(parts[i], ".service") {
				return parts[i]
			}
		}
	}
	return ""
}
