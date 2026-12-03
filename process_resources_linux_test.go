package main

import (
	"os"
	"testing"
	"time"
)

func TestProcessResourcesSamplesRunningProcess(t *testing.T) {
	previousSim := Sim
	Sim = false
	t.Cleanup(func() { Sim = previousSim })
	if _, err := processResources(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2100 * time.Millisecond)
	rows, err := processResources()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.PID != os.Getpid() {
			continue
		}
		if r.Name == "" || r.CPU == nil || r.RSS == nil || *r.RSS == 0 || r.Read == nil || r.Write == nil {
			t.Fatalf("incomplete self measurement: %+v", r)
		}
		return
	}
	t.Fatal("missing current process")
}
