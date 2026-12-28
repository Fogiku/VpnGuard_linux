package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistryRestartAndRevocation(t *testing.T) {
	dir := privateDir(t)
	open := func() *Registry {
		t.Helper()
		r, err := OpenRegistry(dir, [32]byte{9})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Close)
		return r
	}
	r := open()
	pins := func(i, j byte) Pins {
		return Pins{Client: [32]byte{i}, Controller: [32]byte{j}, ClientKey: [32]byte{i}, ControllerKey: [32]byte{j}}
	}
	deny := func(action string, version uint64, p Pins) {
		t.Helper()
		if _, err := r.Apply(action, version, p); err == nil {
			t.Fatal(action, version)
		}
	}
	deny("rotate", 1, pins(1, 2))
	q, err := r.Apply("register", 1, pins(1, 2))
	if err != nil {
		t.Fatal(err)
	}
	if err = q.Record(time.Now(), true, 4, 5); err != nil {
		t.Fatal(err)
	}
	q.Close()
	r.Close()
	if _, err = OpenRegistry(dir, [32]byte{7}); err == nil {
		t.Fatal("different profile")
	}
	r = open()
	deny("resume", 1, pins(1, 3))
	deny("register", 1, pins(1, 2))
	deny("rotate", 3, pins(3, 2))
	q, err = r.Apply("resume", 1, pins(1, 2))
	if err != nil {
		t.Fatal(err)
	}
	first, _ := q.Head(time.Now(), "active", 1)
	if first.Sample.Revision != 4 {
		t.Fatal("lost telemetry")
	}
	q.Close()
	for i, change := range []Pins{pins(3, 2), pins(4, 5)} {
		q, err = r.Apply("rotate", uint64(i+2), change)
		if err != nil {
			t.Fatal(err)
		}
		d, err := q.Head(time.Now(), "rotated", 1)
		if err != nil || d.Watermark != 0 || d.Stream == first.Stream {
			t.Fatal("old data exposed")
		}
		q.Close()
	}
	r.Close()
	r = open()
	deny("resume", 1, pins(1, 2))
	deny("rotate", 4, pins(1, 5))
	deny("rotate", 4, pins(6, 2))
	deny("revoke", 3, Pins{})
	if q, err = r.Apply("revoke", 4, Pins{}); q != nil || err != nil {
		t.Fatal(err)
	}
	r.Close()
	r = open()
	deny("resume", 3, pins(4, 5))
	deny("rotate", 4, pins(6, 5))
	deny("register", 1, pins(6, 5))
	r.Close()
	if err = os.WriteFile(filepath.Join(dir, "enrollment.v1"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenRegistry(dir, [32]byte{9}); err == nil {
		t.Fatal("missing record integrity")
	}
}
