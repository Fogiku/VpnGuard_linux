package main

import (
	"testing"
	"time"
)

func TestAWGTransferAcrossPeers(t *testing.T) {
	var m awg
	now := time.Unix(1000, 0)
	sample := func(name, output string) map[string]float64 {
		now = now.Add(8 * time.Second)
		m.updateTransfer(name, output, now)
		return m.Metrics()
	}
	if len(sample("a", "p 100 200\nq 10 5")) != 0 {
		t.Fatal("unexpected baseline rate")
	}
	got := sample("a", "q 40 15\np 110 225")
	if got["rx"] != 40 || got["tx"] != 35 {
		t.Fatal(got)
	}
	if len(sample("a", "")) != 0 || len(sample("a", "q 100 200")) != 0 {
		t.Fatal("stale rates after missing dump")
	}
	got = sample("a", "q 100 210")
	if rx, ok := got["rx"]; !ok || rx != 0 || got["tx"] != 10 {
		t.Fatal(got)
	}
	if len(sample("b", "q 10000 20000")) != 0 {
		t.Fatal("mixed tunnel counters")
	}
}
