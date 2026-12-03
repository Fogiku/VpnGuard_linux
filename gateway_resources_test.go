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

func TestProcessServiceHierarchy(t *testing.T) {
	for input, want := range map[string]string{
		"0::/system.slice/ollama.service":                                                 "ollama.service",
		"2:cpu:/system.slice/unrelated.service\n1:name=systemd:/system.slice/foo.service": "foo.service",
		"0::/user.slice/user@1000.service/app.slice/client.service/worker":                "client.service",
		"0::/system.slice/session.scope":                                                  "",
	} {
		if got := processService(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}

func TestCounterValueExactField(t *testing.T) {
	value, ok := counterValue(" read_bytes_extra: 130\n\tread_bytes: 42", "read_bytes:")
	if !ok || value != 42 {
		t.Fatalf("got %d, %t", value, ok)
	}
}
