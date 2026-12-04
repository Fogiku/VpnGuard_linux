package main

import (
	"strings"
	"testing"
	"time"
)

func TestTrafficWindowDeltas(t *testing.T) {
	a := map[string]byteReading{"peer": {"key", 100}, "reset": {"key", 500}, "idle": {"key", 100}, "replaced": {"old", 200}}
	b := map[string]byteReading{"peer": {"key", 600}, "reset": {"key", 100}, "idle": {"key", 100}, "replaced": {"new", 300}, "first": {"new", 1000}}
	got := windowRates(a, b, 5*time.Second)
	if len(got) != 2 || got["peer"] != 800 {
		t.Fatal(got)
	}
	if v, ok := got["idle"]; !ok || v != 0 {
		t.Fatal(got)
	}
	if len(windowRates(a, b, time.Minute)) != 0 {
		t.Fatal("stale interval")
	}
}

func TestTrafficSnapshotClockRollback(t *testing.T) {
	previous := latestTraffic.Load()
	t.Cleanup(func() { latestTraffic.Store(previous) })
	now := time.Now()
	for _, tc := range []struct {
		offset time.Duration
		fresh  bool
	}{
		{time.Minute, false}, {-time.Minute, false}, {-time.Second, true},
	} {
		snapshot := &trafficWindow{At: now.Add(tc.offset).UnixMilli(), Rates: map[string]float64{"wg.rx": 10}}
		latestTraffic.Store(snapshot)
		if got := currentTraffic(); (got == snapshot) != tc.fresh {
			t.Fatalf("offset %s: unexpected traffic snapshot", tc.offset)
		}
	}
}

func TestInterfaceBytesIdentity(t *testing.T) {
	read := func(first, last string) func(string) (string, error) {
		return func(path string) (string, error) {
			if strings.HasSuffix(path, "/ifindex") {
				value := first
				first = last
				return value, nil
			}
			return "0", nil
		}
	}
	a, b := map[string]byteReading{}, map[string]byteReading{}
	interfaceBytes(a, "wg1", "rx", "tx", read("23", "23"))
	interfaceBytes(b, "wg12", "rx", "tx", read("3", "3"))
	if len(a) != 2 || len(b) != 2 || len(windowRates(a, b, time.Second)) != 0 {
		t.Fatal("interface names and indexes must identify distinct counters")
	}
	changed := map[string]byteReading{}
	if index := interfaceBytes(changed, "wg1", "rx", "tx", read("23", "24")); index != "" || len(changed) != 0 {
		t.Fatal("published counters during interface replacement")
	}
}
