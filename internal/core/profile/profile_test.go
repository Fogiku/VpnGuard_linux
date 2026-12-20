package profile

import (
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/state"
)

var initial = config.Revision{Number: 7, Settings: config.Settings{Schema: 1, Parallel: 3, TimeoutMS: 60}}
var edit = config.Request{ExpectedRevision: 7, Reason: "probe budget", Settings: config.Settings{Schema: 1, Parallel: 6, TimeoutMS: 60}}

func setup(t *testing.T) (*Profile, config.Plan) {
	t.Helper()
	p, err := New("lan", initial)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := p.Preview(edit)
	if err != nil {
		t.Fatal(err)
	}
	return p, plan
}

func observe(d state.Record, actual config.Settings) state.Record {
	d.Kind, d.Owner, d.Source = state.Observed, Reader, "collector"
	d.Recorded = d.Recorded.Add(time.Millisecond)
	d.Expires = d.Recorded.Add(time.Minute)
	d.Digest = sha256.Sum256(Normalized(d.Key.Scope, actual))
	return d
}

func TestReadback(t *testing.T) {
	p, plan := setup(t)
	d, err := p.Begin("admin", edit, plan.Digest)
	if err != nil {
		t.Fatal(err)
	}
	now := d.Recorded.Add(time.Second)
	p.clock = func() time.Time { return now }
	sample := observe(d, edit.Settings)
	if d.Digest != sha256.Sum256([]byte("probe-pool/1/lan/6/60")) || d.Version.Revision != 8 {
		t.Fatal(d)
	}
	for _, change := range []func(*state.Record){
		func(r *state.Record) { r.Owner = "operation" }, func(r *state.Record) { r.Version.Generation++ },
		func(r *state.Record) { r.Version.Revision-- }, func(r *state.Record) { r.Key.Scope = "wg" },
		func(r *state.Record) { r.Digest = plan.Digest }, func(r *state.Record) { r.Expires = now },
		func(r *state.Record) { r.Recorded = d.Recorded }, func(r *state.Record) { r.Recorded = now.Add(time.Second) },
		func(r *state.Record) { r.Kind = state.Desired },
	} {
		bad := sample
		change(&bad)
		if p.Resolve(bad, edit.Settings) == nil {
			t.Fatal(bad)
		}
	}
	if err = p.Resolve(sample, initial.Settings); err != config.ErrUnverified {
		t.Fatal(err)
	}
	if err = p.Resolve(observe(d, initial.Settings), initial.Settings); err != config.ErrUnverified {
		t.Fatal(err)
	}
	before := p.Snapshot()
	observed, ok := before.Target.Get(state.Observed)
	if !ok || observed.Digest == d.Digest || before.Pending == nil || before.Active != initial {
		t.Fatal(before)
	}
	before.Pending.Plan.Next = initial.Settings
	sample.Recorded = now
	if err = p.Resolve(sample, edit.Settings); err != nil {
		t.Fatal(err)
	}
	after := p.Snapshot()
	a, ok := after.ActiveState.Get(state.Applied)
	if !ok || a.Digest != d.Digest || a.Version != d.Version || after.Pending != nil || after.Active.Settings != edit.Settings || after.Active.Number != 8 {
		t.Fatal(after)
	}
	if _, ok := before.Target.Get(state.Applied); ok {
		t.Fatal("old snapshot changed")
	}
	if err = p.Resolve(sample, edit.Settings); err != config.ErrConflict {
		t.Fatal(err)
	}
	if _, err = p.Begin("owner", edit, plan.Digest); err != config.ErrConflict {
		t.Fatal(err)
	}
	if _, err = p.Cancel(d); err != config.ErrConflict {
		t.Fatal(err)
	}
}

func TestCancellationAndRetry(t *testing.T) {
	p, plan := setup(t)
	d, err := p.Begin("admin", edit, plan.Digest)
	if err != nil {
		t.Fatal(err)
	}
	now := d.Recorded.Add(time.Second)
	p.clock = func() time.Time { return now }
	previous, err := p.Cancel(d)
	if err != nil || previous.Version.Revision != 7 || previous.Version.Generation <= d.Version.Generation {
		t.Fatal(previous, err)
	}
	if _, err = p.Cancel(previous); err != config.ErrConflict {
		t.Fatal(err)
	}
	if _, err = p.Preview(edit); err != config.ErrConflict {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err = p.Resolve(observe(d, edit.Settings), edit.Settings); err == nil {
		t.Fatal("late success")
	}
	if !p.Snapshot().Cancelling {
		t.Fatal("released without rollback proof")
	}
	if err = p.Resolve(observe(previous, initial.Settings), initial.Settings); err != nil {
		t.Fatal(err)
	}
	next, err := p.Begin("admin", edit, plan.Digest)
	if err != nil || next.Version.Generation <= previous.Version.Generation || next.Digest != d.Digest {
		t.Fatal(next, err)
	}
	if _, err = p.Cancel(d); err != config.ErrConflict {
		t.Fatal("stale cancel", err)
	}
	late := observe(next, edit.Settings)
	late.Version = d.Version
	now = now.Add(time.Second)
	if err = p.Resolve(late, edit.Settings); err != state.ErrStale {
		t.Fatal(err)
	}
	s := p.Snapshot()
	if a, ok := s.ActiveState.Get(state.Applied); !ok || a.Version != previous.Version || s.Active != initial || s.Cancelling {
		t.Fatal(s)
	}
	if _, ok := s.Target.Get(state.Applied); ok {
		t.Fatal("previous confirmation leaked")
	}
}

func TestConcurrencyAndIsolation(t *testing.T) {
	p, plan := setup(t)
	other, err := New("wg", initial)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.Begin("admin", edit, plan.Digest); err != config.ErrConflict {
		t.Fatal(err)
	}
	if _, err = p.Begin("", edit, plan.Digest); err != config.ErrInvalid {
		t.Fatal(err)
	}
	results := make(chan state.Record, 64)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() {
			d, err := p.Begin("admin", edit, plan.Digest)
			if err == nil {
				results <- d
			} else if err != config.ErrConflict {
				t.Error(err)
			}
			snap := p.Snapshot()
			if snap.Pending == nil || snap.Active != initial {
				t.Error("partial transition")
			}
		})
	}
	wg.Wait()
	if len(results) != 1 || other.Snapshot().Pending != nil {
		t.Fatal(len(results))
	}
	d := <-results
	p.clock = func() time.Time { return d.Recorded.Add(time.Second) }
	race := make(chan error, 2)
	wg.Go(func() { _, err := p.Cancel(d); race <- err })
	wg.Go(func() { race <- p.Resolve(observe(d, edit.Settings), edit.Settings) })
	wg.Wait()
	first, second := <-race, <-race
	if (first == nil) == (second == nil) {
		t.Fatal(first, second)
	}
	snap := p.Snapshot()
	if snap.Cancelling != (snap.Active == initial) || snap.Cancelling != (snap.Pending != nil) {
		t.Fatal(snap)
	}
}
