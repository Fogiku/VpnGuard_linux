package routing

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func watchFrame(t *testing.T, c Candidate, now int64, conns ...Connection) Frame {
	t.Helper()
	f := Frame{Sequence: 1, Policies: snapshot(t, c), Active: ActivePolicy{c.Fence, now, now + 90, map[string]bool{"vpn1": true, "vpn2": true}}}
	for i, conn := range conns {
		f.Samples = append(f.Samples, Sample{uint64(i + 1), ConnectionObservation{conn, Route, "vpn1", now, now + 30}})
	}
	return f
}

func TestWatchLeaseTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now().Unix()
		c, first := domains()
		c.Answers[0].Observed, c.Answers[0].Expires = now, now+5
		second := first
		second.ID = "second"
		second.Flow.Member = c.Members[1]
		a := c.Answers[0]
		a.Member, a.Expires = second.Flow.Member, now+20
		c.Answers = append(c.Answers, a)
		f := watchFrame(t, c, now, first, second)
		f.Samples[1].Observation.Until = now + 8
		input := make(chan Frame, 1)
		input <- f
		results := make(chan ReviewBatch, 4)
		done := make(chan error, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			done <- Watch(ctx, c.Fence, input, func(_ context.Context, b ReviewBatch) error { results <- b; return nil })
		}()
		if b := <-results; b.Next != now+5 || b.Changes[0].Change != Keep {
			t.Fatal(b)
		}
		if b := <-results; time.Now().Unix() != now+5 || b.Next != now+8 || b.Changes[0].Target.Reason != PendingDNS || b.Changes[1].Change != Keep {
			t.Fatal(b)
		}
		if b := <-results; time.Now().Unix() != now+8 || b.Next != 0 || b.Changes[0].Cause != ErrStale {
			t.Fatal(b)
		}
		close(input)
		if err := <-done; err != nil || len(results) != 1 || !(<-results).Reset {
			t.Fatal(err)
		}
	})
}

func TestWatchReserveAndClassification(t *testing.T) {
	c := profile("home", "vpn1")
	c.Rules[0].Target.Reserve = "vpn2"
	a := Connection{"one", 4000, voiceFlow(c.Members[0])}
	b := Connection{"two", 4001, voiceFlow(c.Members[1])}
	m := monitor{fence: c.Fence}
	f := watchFrame(t, c, 100, a, b)
	if batch, err := m.accept(f, 100); err != nil || len(batch.Changes) != 2 {
		t.Fatal(err, batch)
	}
	f.Sequence++
	f.Active.Up["vpn1"] = false
	f.Samples[1].Observation.Connection.Flow.Class = ""
	batch, err := m.accept(f, 101)
	if err != nil || batch.Changes[0].Change != Reconnect || batch.Changes[0].Target.Reason != ReserveUsed ||
		batch.Changes[0].Target.Exit != "vpn2" || batch.Changes[1].Target.Reason != PendingClass || len(m.live) != 0 {
		t.Fatal(batch, err)
	}
	f.Sequence++
	f.Active.Up["vpn1"] = true
	batch, err = m.accept(f, 102)
	if err != nil || batch.Changes[0].Cause != ErrStale || len(m.live) != 0 {
		t.Fatal("retired instance revived", batch, err)
	}
	f.Samples = f.Samples[:1]
	f.Samples[0].Serial = 3
	f.Samples[0].Observation.Connection.ID = "fresh"
	f.Samples[0].Observation.Seen = 103
	f.Sequence++
	if _, err = m.accept(f, 103); err != nil || len(m.live) != 1 {
		t.Fatal(err)
	}
	c.Fence.Generation++
	c.Rules[0].Target = Target{Action: Route, Exit: "vpn2"}
	f.Active.Fence, f.Policies = c.Fence, snapshot(t, c)
	f.Sequence++
	batch, err = m.accept(f, 104)
	if err != nil || batch.Changes[0].Change != Reconnect || batch.Changes[0].Target.Exit != "vpn2" {
		t.Fatal(batch, err)
	}
}

func TestWatchRejectsBadSnapshots(t *testing.T) {
	c := profile("home", "vpn1")
	a := Connection{"one", 4000, voiceFlow(c.Members[0])}
	for _, tc := range []struct {
		name string
		edit func(*Frame)
		want error
	}{
		{"replay", func(f *Frame) { f.Sequence-- }, ErrStale},
		{"wrong-owner", func(f *Frame) { f.Active.Fence.Epoch++ }, ErrStale},
		{"missing-plan", func(f *Frame) { f.Policies = Profiles{} }, ErrStale},
		{"repeat-serial", func(f *Frame) {
			v := f.Samples[0]
			v.Observation.Connection.ID = "two"
			f.Samples = append(f.Samples, v)
		}, ErrConflict},
		{"expired", func(f *Frame) { f.Active.Until = f.Active.From }, ErrStale},
		{"reuse-generation", func(f *Frame) { v := profile("home", "vpn2"); f.Policies = snapshot(t, v) }, ErrStale},
		{"overflow", func(f *Frame) { f.Samples = make([]Sample, 4097) }, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := make(chan Frame, 2)
			f := watchFrame(t, c, time.Now().Unix(), a)
			input <- f
			f.Sequence++
			f.Samples = slices.Clone(f.Samples)
			tc.edit(&f)
			input <- f
			close(input)
			var got []ReviewBatch
			err := Watch(t.Context(), c.Fence, input, func(_ context.Context, b ReviewBatch) error { got = append(got, b); return nil })
			if !errors.Is(err, tc.want) || len(got) != 2 || !got[1].Reset || got[1].Sequence != 1 {
				t.Fatal(err, got)
			}
		})
	}
}

func TestWatchCapacityAndDrift(t *testing.T) {
	c := profile("home", "vpn1")
	conns := make([]Connection, 4096)
	for i := range conns {
		conns[i] = Connection{fmt.Sprintf("conn-%04d", i), uint16(4000 + i), voiceFlow(c.Members[0])}
	}
	f := watchFrame(t, c, 100, conns...)
	m := monitor{fence: c.Fence}
	if _, err := m.accept(f, 100); err != nil || len(m.live) != 4096 {
		t.Fatal(err)
	}
	f.Sequence++
	f.Samples[1].Observation.Exit = "vpn2"
	f.Samples[2].Observation.Until++
	f.Samples = f.Samples[1:]
	batch, err := m.accept(f, 101)
	if err != nil || len(batch.Changes) != 4096 || len(m.live) != 4093 || batch.Changes[0].Cause != ErrStale || batch.Changes[1].Cause != ErrConflict || batch.Changes[2].Cause != ErrStale {
		t.Fatal(err, len(m.live))
	}
}

func TestWatchPublisherFailure(t *testing.T) {
	c := profile("home", "vpn1")
	input := make(chan Frame, 1)
	input <- watchFrame(t, c, time.Now().Unix())
	close(input)
	var reset bool
	failure := errors.New("output unavailable")
	err := Watch(t.Context(), c.Fence, input, func(_ context.Context, b ReviewBatch) error {
		if !b.Reset {
			return failure
		}
		reset = true
		return nil
	})
	if !errors.Is(err, failure) || !reset {
		t.Fatal(err, reset)
	}
}

func TestSelectorLease(t *testing.T) {
	c, v := domains()
	p := compile(t, c)
	if p.NextFlowChange(v.Flow, 99) != 100 || p.NextFlowChange(v.Flow, 101) != 110 || p.NextFlowChange(v.Flow, 110) != 0 {
		t.Fatal("wrong DNS interval")
	}
	v.Flow.Protocol = "tcp"
	if p.NextFlowChange(v.Flow, 101) != 0 {
		t.Fatal("unrelated transport blocked")
	}
	v.Flow.Protocol = "udp"
	v.Flow.Member = c.Members[1]
	if p.NextFlowChange(v.Flow, 101) != 0 {
		t.Fatal("unrelated member blocked")
	}
}
