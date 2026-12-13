package main

import (
	"os"
	"sync"
	"time"
)

// The process page, dashboard and governor use the same short-lived sample.
// Keep the original /proc/stat counters to compute independent time windows.
type hostSample struct {
	at  time.Time
	cpu cpuSample
	ram *byteUsage
}

var hostStats struct {
	sync.Mutex
	value hostSample
}

func readHostSample() hostSample {
	hostStats.Lock()
	defer hostStats.Unlock()
	if time.Since(hostStats.value.at) < 500*time.Millisecond {
		return hostStats.value
	}
	cpu, _ := os.ReadFile("/proc/stat")
	ram, _ := os.ReadFile("/proc/meminfo")
	hostStats.value = hostSample{time.Now(), readCPUSample(string(cpu)), memoryUsage(string(ram))}
	return hostStats.value
}
