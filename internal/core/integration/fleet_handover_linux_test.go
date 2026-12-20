package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
)

func TestPilotFleetHandover(t *testing.T) {
	opts, p := lab(t)
	ctx := t.Context()
	o, stop, done := startPilot(t, opts, p)
	cmd := edit(t, o)
	result := <-submit(t, o, cmd)
	if result.Err != nil || result.Phase != op.Committed {
		t.Fatal(result)
	}
	if err := pilot.Handover(ctx, opts, 8, p); !errors.Is(err, store.ErrBusy) {
		t.Fatal(err)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := pilot.Handover(ctx, opts, 7, p); !errors.Is(err, op.ErrInvalid) {
		t.Fatal(err)
	}
	before, err := p.Inspect(ctx, opts.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if err = pilot.Handover(ctx, opts, 8, p); err != nil {
		t.Fatal(err)
	}
	// A delayed transfer and a delayed write with a higher generation
	// are both invalid once the previous epoch has been fenced.
	if err = p.TransferEpoch(ctx, pilot.Transfer{Before: before, NextEpoch: 9}); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	change := pilot.Change{
		Probe: recovery.Probe{ID: "late", Scope: opts.Scope, Epoch: opts.Epoch, Generation: before.Receipt.Generation + 1,
			Resources: []string{"probe-pool/" + opts.Scope}},
		Before: before.Actual, After: opts.Baseline, Until: time.Now().Add(time.Minute),
	}
	if err = p.Apply(ctx, change); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	if err = member(t, opts, p).Run(ctx); !errors.Is(err, state.ErrUnverified) {
		t.Fatal(err)
	}
	opts.Epoch = 8
	start := time.Now()
	o, stop, done = startPilot(t, opts, p)
	s := o.Status()
	observed, fresh := s.Views.Get(state.Observed)
	desired, ok := s.Views.Get(state.Desired)
	if !s.Ready || !fresh || !ok || observed.Recorded.Before(start) || observed.Digest != desired.Digest || desired.Version.Revision != 1 {
		t.Fatal(s)
	}
	if replay := <-submit(t, o, cmd); !replay.Replay || replay.ID != result.ID || replay.Err != nil {
		t.Fatal(replay)
	}
	if r := <-submit(t, o, fleetEdit(t, o, 1)); r.Err != nil || r.Phase != op.Committed || r.Replay {
		t.Fatal(r)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	receipt, err := p.Receipt(ctx)
	if err != nil || receipt.Epoch != 8 || receipt.Writes != 2 || receipt.Generation != before.Receipt.Generation+1 {
		t.Fatal(receipt, err)
	}
}

func TestPilotFleetRejectsUnverifiedHandover(t *testing.T) {
	for _, cut := range []string{"cached", "drift", "receipt", "after"} {
		t.Run(cut, func(t *testing.T) {
			opts, p := lab(t)
			ctx := t.Context()
			f := faults{Pool: p, inspect: func(ctx context.Context, scope string) (pilot.Observation, error) {
				v, err := p.Inspect(ctx, scope)
				switch cut {
				case "cached":
					v.Recorded = v.Recorded.Add(-time.Second)
				case "drift":
					v.Actual.Parallel++
				case "receipt":
					v.Receipt.Partial = true
				case "after":
					if v.Epoch == 8 {
						v.Receipt.Generation++
					}
				}
				return v, err
			}}
			if err := pilot.Handover(ctx, opts, 8, f); !errors.Is(err, state.ErrUnverified) {
				t.Fatal(err)
			}
			// A failed post-transfer check must not reinstate old authority.
			want := opts.Epoch
			if cut == "after" {
				want = 8
			}
			if r, err := p.Receipt(ctx); err != nil || r.Epoch != want || r.Writes != 0 {
				t.Fatal(r, err)
			}
		})
	}
}
