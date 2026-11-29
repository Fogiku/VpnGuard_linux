package main

import "testing"

func TestGatewayResourceCounters(t *testing.T) {
	cpu := readCPUSample("cpu  12 5 6 70 4 1 1 1 8 4\ncpu0 0\ncpu1 0\nctxt 100")
	if cpu.total != 100 || cpu.idle != 74 || cpu.cores != 2 {
		t.Fatal(cpu)
	}
	ram := memoryUsage("MemTotal: 1000 kB\nMemFree: 50 kB\nMemAvailable: 250 kB")
	if ram == nil || ram.Used != 750*1024 || ram.Total != 1000*1024 {
		t.Fatal(ram)
	}
	if memoryUsage("MemTotal: 1000 kB") != nil || memoryUsage("MemTotal: 1 kB\nMemAvailable: 2 kB") != nil {
		t.Fatal("accepted unavailable memory counters")
	}
}
