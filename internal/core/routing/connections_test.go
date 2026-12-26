package routing

import (
	"slices"
	"testing"
)

func TestConnectionsAcrossGenerations(t *testing.T) {
	c := profile("home", "vpn1")
	up := map[string]bool{"vpn1": true, "vpn2": true}
	old := snapshot(t, c)
	var pins []Pin
	var seen []ConnectionObservation
	for i, name := range []string{"voice", "work", "gone", "drift", "reused", "missing"} {
		f := voiceFlow(c.Members[0])
		exit := "vpn1"
		if i == 1 {
			f.Class, f.Protocol, f.DstPort = "youtube", "tcp", 443
			exit = "vpn2"
		}
		conn := Connection{ID: name, SrcPort: uint16(5001 + i), Flow: f}
		pin, err := old.Track(c.Fence, conn, Route, exit, up, 100, 200)
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, pin)
		if name == "missing" {
			continue
		}
		o := ConnectionObservation{conn, Route, exit, 105, 130}
		switch name {
		case "gone":
			o.Until = 110
		case "drift":
			o.Actual, o.Exit = Direct, ""
		case "reused":
			o.Connection.SrcPort++
		}
		seen = append(seen, o)
	}
	c.Rules[0].Target.Exit = "vpn2"
	c.Fence.Generation++
	s := snapshot(t, c)
	active := ActivePolicy{c.Fence, 100, 150, up}
	results, next, err := s.ReviewConnections(active, pins, seen, 110)
	if err != nil || len(results) != 6 || next != 130 {
		t.Fatal(results, next, err)
	}
	for _, r := range results {
		switch r.ID {
		case "work":
			if r.Change != Keep || r.Next.expires != 150 || r.Target.Exit != "vpn2" || r.Cause != nil {
				t.Fatal(r)
			}
		case "voice":
			if r.Change != Reconnect || r.Target.Exit != "vpn2" || r.Next != (Pin{}) || r.Cause != nil {
				t.Fatal(r)
			}
		default:
			if r.Change != Stop || r.Cause == nil || r.Target.Action != Block || r.Next != (Pin{}) {
				t.Fatal(r)
			}
		}
	}
	slices.Reverse(seen)
	slices.Reverse(pins)
	if again, _, err := s.ReviewConnections(active, pins, seen, 110); err != nil || !slices.Equal(again, results) {
		t.Fatal(again, err)
	}
	for _, bad := range [][]ConnectionObservation{append(slices.Clone(seen), seen[0]), {{Connection: Connection{ID: "foreign"}}}} {
		if got, _, err := s.ReviewConnections(active, pins, bad, 110); err != ErrConflict || got != nil {
			t.Fatal(got, err)
		}
	}
	if got, _, err := s.ReviewConnections(active, []Pin{pins[0], pins[0]}, nil, 110); err != ErrConflict || got != nil {
		t.Fatal(got, err)
	}
	active.Fence.Epoch++
	if got, _, err := s.ReviewConnections(active, pins, seen, 110); err != ErrStale || got != nil {
		t.Fatal(got, err)
	}
}

func TestConnectionsExpiry(t *testing.T) {
	c, conn := domains()
	s := snapshot(t, c)
	active := ActivePolicy{c.Fence, 100, 120, map[string]bool{"vpn1": true}}
	pin, err := s.Track(c.Fence, conn, Route, "vpn1", active.Up, 100, 200)
	if err != nil {
		t.Fatal(err)
	}
	obs := []ConnectionObservation{{conn, Route, "vpn1", 101, 190}}
	run := func(at int64) (Transition, int64) {
		t.Helper()
		got, next, err := s.ReviewConnections(active, []Pin{pin}, obs, at)
		if err != nil || len(got) != 1 {
			t.Fatal(got, err)
		}
		return got[0], next
	}
	first, when := run(102)
	if when != 110 || first.Change != Keep {
		t.Fatal(first, when)
	}
	pin = first.Next
	obs[0].Seen = 110
	if r, n := run(110); r.Change != Stop || r.Target.Reason != PendingDNS || n != 0 {
		t.Fatal(r, n)
	}
	if r, n := run(120); r.Change != Stop || r.Cause != ErrStale || n != 0 {
		t.Fatal(r, n)
	}
	c.Fence.Generation++
	c.Answers[0].Generation++
	c.Answers[0].Expires = 170
	s = snapshot(t, c)
	active.Fence, active.Until = c.Fence, 175
	if r, _ := run(120); r.Change != Stop || r.Cause != ErrStale {
		t.Fatal("extended an expired pin", r)
	}
}
