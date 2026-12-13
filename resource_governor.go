package main

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

type resourceBudget struct {
	Profile          string `json:"profile"`
	QualityProbes    int    `json:"qualityProbes"`
	OptionalParallel int    `json:"optionalParallel"`
	DPICapture       bool   `json:"dpiCapture"`
	HTTPSDiagnostics bool   `json:"httpsDiagnostics"`
	Prewarm          bool   `json:"prewarm"`
}

var governor struct {
	sync.Mutex
	at       time.Time
	budget   resourceBudget
	active   int
	deferred uint64
}

func pressureAverage(raw, kind string) float64 {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, kind+" ") {
			continue
		}
		for _, field := range strings.Fields(line) {
			if avg, ok := strings.CutPrefix(field, "avg10="); ok {
				value, err := strconv.ParseFloat(avg, 64)
				if err == nil && value >= 0 && value <= 100 {
					return value
				}
			}
		}
	}
	return 0
}

func computeResourceBudget(ram *byteUsage, cpuPressure, memoryPressure, ioPressure string) resourceBudget {
	b := resourceBudget{"normal", maxQualityProbes, 2, true, true, true}
	if qualityProbeBudget(ram) < maxQualityProbes || pressureAverage(cpuPressure, "some") >= 35 ||
		pressureAverage(memoryPressure, "some") >= 10 || pressureAverage(ioPressure, "full") >= 15 {
		b = resourceBudget{"constrained", 2, 1, false, false, false}
	}
	if pressureAverage(memoryPressure, "full") >= 10 {
		b = resourceBudget{"critical", 1, 1, false, false, false}
	}
	return b
}

func currentResourceBudget() resourceBudget {
	governor.Lock()
	defer governor.Unlock()
	now := time.Now()
	if governor.at.IsZero() || now.Sub(governor.at) >= 5*time.Second {
		var cpu, memory, io string
		var ram *byteUsage
		if !Sim {
			if liveKernel() {
				ram = readHostSample().ram
			} else {
				data, _ := S.ReadFile("/proc/meminfo")
				ram = memoryUsage(data)
			}
			cpu, _ = S.ReadFile("/proc/pressure/cpu")
			memory, _ = S.ReadFile("/proc/pressure/memory")
			io, _ = S.ReadFile("/proc/pressure/io")
		}
		governor.budget = computeResourceBudget(ram, cpu, memory, io)
		governor.at = now
	}
	return governor.budget
}

func beginOptionalWork(allowed bool, budget resourceBudget) (func(), bool) {
	governor.Lock()
	defer governor.Unlock()
	if !allowed || governor.active >= budget.OptionalParallel {
		governor.deferred++
		return nil, false
	}
	governor.active++
	return func() {
		governor.Lock()
		governor.active--
		governor.Unlock()
	}, true
}

func optionalWorkTotals() (int, uint64) {
	governor.Lock()
	defer governor.Unlock()
	return governor.active, governor.deferred
}
