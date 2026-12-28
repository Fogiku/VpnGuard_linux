package controller

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"vpnguard/contracts/remote"
)

func TestFleetIsolation(t *testing.T) {
	a := Target{"one", "127.0.0.1:56001", "east", privateDir(t), false}
	b := Target{"two", "127.0.0.1:56002", "west", privateDir(t), true}
	for _, change := range []func(*Target){
		func(c *Target) { c.Address = "192.0.2.1:9000" },
		func(c *Target) { c.Address = a.Address },
		func(c *Target) { c.Directory = a.Directory },
		func(c *Target) { c.ID = a.ID },
		func(c *Target) { c.Scope = "" }} {
		bad := b
		change(&bad)
		if _, err := openTargets([]Target{a, bad}); err == nil {
			t.Fatal("overlap or remote listener")
		}
	}
	targets, err := openTargets([]Target{a, b})
	if err != nil {
		t.Fatal(err)
	}
	defer targets["one"].close()
	defer targets["two"].close()
	var buf bytes.Buffer
	out := json.NewEncoder(&buf)
	w := &offer{"nonce", make(chan Patch, 1), make(chan Outcome, 1)}
	e := targets["two"]
	e.current = w
	p := Patch{"adjust", "nonce", time.Now().Add(5 * time.Second).UnixMilli(), remote.Edit{Parallel: 4, TimeoutMS: 60}}
	for _, change := range []func(*Patch){
		func(c *Patch) { c.Edit.Parallel = 0 }, func(c *Patch) { c.Edit.TimeoutMS = 60001 },
		func(c *Patch) { c.Ticket = "other" }, func(c *Patch) { c.DeadlineMS = 1 },
		func(c *Patch) { c.DeadlineMS = time.Now().Add(time.Hour).UnixMilli() },
	} {
		bad := p
		change(&bad)
		if e.submit(bad, out) != nil || len(w.input) != 0 || !bytes.Contains(buf.Bytes(), []byte("rejected")) {
			t.Fatal("bad edit accepted")
		}
		buf.Reset()
	}
	if e.submit(p, out) != nil || len(w.input) != 1 || buf.Len() != 0 {
		t.Fatal("edit not queued")
	}
	if e.submit(p, out) != nil || !bytes.Contains(buf.Bytes(), []byte("rejected")) {
		t.Fatal("duplicate accepted")
	}
	buf.Reset()
	if e.finish(out) != nil || !bytes.Contains(buf.Bytes(), []byte("unknown")) || e.current != nil || e.pending != "" {
		t.Fatal("ambiguous request was not retired")
	}
}
