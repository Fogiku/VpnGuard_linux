package main

import (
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
