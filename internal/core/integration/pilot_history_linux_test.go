package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

// Exercise the live worker boundary, not just the coordinator. A preview
// issued under the old epoch cannot bypass the current journal or the executor.
func TestPilotRestoreAcrossHandover(t *testing.T) {
	opts, p := lab(t)
	o, stop, done := startPilot(t, opts, p)
	if r := <-submit(t, o, edit(t, o)); r.Err != nil || r.Phase != op.Committed {
		t.Fatal(r)
	}
	req, plan, err := o.PreviewRestore(t.Context(), 0, 1, "restore baseline")
	if err != nil || plan.Next != opts.Baseline || len(plan.Diff()) != 2 {
		t.Fatal(plan, err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if _, err = o.History(t.Context(), 0, 2); !errors.Is(err, pilot.ErrNotReady) {
		t.Fatal(err)
	}
	if err = pilot.Handover(t.Context(), opts, opts.Epoch+1, p); err != nil {
		t.Fatal(err)
	}
	opts.Epoch++
	o, stop, done = startPilot(t, opts, p)
	defer stop()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = o.History(cancelled, 0, 2); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	page, err := o.History(t.Context(), 0, 2)
	if err != nil || len(page.Entries) != 1 || page.Watermark != 1 || page.Entries[0].Change.Actor != "admin" {
		t.Fatal(page, err)
	}
	cmd := workflow.Command{Actor: "operator", Token: "restore-1", Request: req, Digest: plan.Digest, Deadline: time.Now().Add(time.Minute)}
	bad := cmd
	bad.Digest[0] ^= 1
	if r := <-submit(t, o, bad); !errors.Is(r.Err, config.ErrConflict) {
		t.Fatal(r)
	}
	for _, replay := range []bool{false, true} {
		if r := <-submit(t, o, cmd); r.Err != nil || r.Phase != op.Committed || r.Replay != replay {
			t.Fatal(r)
		}
	}
	if _, _, err = o.PreviewRestore(t.Context(), 0, 1, "stale"); !errors.Is(err, config.ErrConflict) {
		t.Fatal(err)
	}
	page, err = o.History(t.Context(), 1, 1)
	if err != nil || page.Watermark != 2 || len(page.Entries) != 1 {
		t.Fatal(page, err)
	}
	change := page.Entries[0].Change
	if change.Actor != "operator" || change.Reason != req.Reason || change.Plan.Next != opts.Baseline {
		t.Fatal(change)
	}
	receipt, err := p.Receipt(t.Context())
	if err != nil || receipt.Actual != opts.Baseline || receipt.Epoch != opts.Epoch || receipt.Writes != 2 {
		t.Fatal(receipt, err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}

	// Snapshot acknowledgement may prune pending notifications, but it
	// must never destroy the committed history needed for a future restore.
	err = store.WithActive(t.Context(), opts.Directory, func(db *store.Store) error {
		events, e := db.CatchUpPolicy(t.Context(), opts.Scope, 0, store.ReplayLimits{MaxEvents: 1, MaxBytes: 4096, MaxAge: time.Hour})
		if e != nil {
			return e
		}
		if events.Reason != store.EventLimit || events.Snapshot == nil || events.Snapshot.Watermark != 2 || events.Snapshot.EventID != receipt.ID {
			t.Fatalf("unexpected catch-up: %+v", events)
		}
		return db.AcknowledgeSnapshot(t.Context(), *events.Snapshot)
	})
	if err != nil {
		t.Fatal(err)
	}
	o, stop, done = startPilot(t, opts, p)
	defer stop()
	page, err = o.History(t.Context(), 0, 2)
	if err != nil || len(page.Entries) != 2 || page.Entries[1].Change != change {
		t.Fatal(page, err)
	}
	_, next, err := o.PreviewRestore(t.Context(), 1, 2, "return to custom limits")
	if err != nil || next.Next != page.Entries[0].Change.Plan.Next {
		t.Fatal(next, err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

// One interrupted profile must be reconciled by its existing owner before
// changing epochs. A second profile in the same store can then operate
// without inheriting the cancelled operation or its event cursor.
func TestFleetTransferAfterCompensation(t *testing.T) {
	a, first, b, second := twoPools(t)
	ctx := t.Context()
	crashPartial(t, a, first, "before-cancel", false)
	if err := pilot.Handover(ctx, a, a.Epoch+1, first); !errors.Is(err, store.ErrUnresolved) {
		t.Fatalf("transferred unresolved profile: %v", err)
	}
	x, y := member(t, a, first), member(t, b, second)
	stop, done := startFleet(t, y, x)
	if r := <-submit(t, x, edit(t, x)); r.Err != nil || !r.Replay || r.Phase != op.Compensated {
		t.Fatal(r)
	}
	if r := <-submit(t, y, edit(t, y)); r.Err != nil || r.Replay || r.Phase != op.Committed {
		t.Fatal(r)
	}
	for i, o := range []*pilot.Owner{x, y} {
		page, err := o.History(ctx, 0, 1)
		if err != nil || page.Watermark != uint64(i) || len(page.Entries) != i {
			t.Fatal(i, page, err)
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := pilot.Handover(ctx, a, a.Epoch+1, first); err != nil {
		t.Fatal(err)
	}
	a.Epoch++
	x, y = member(t, a, first), member(t, b, second)
	stop, done = startFleet(t, x, y)
	cmd := edit(t, x)
	cmd.Token = "new-attempt"
	if r := <-submit(t, x, cmd); r.Err != nil || r.Replay || r.Phase != op.Committed {
		t.Fatal(r)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r, err := first.Receipt(ctx)
	if err != nil || r.Epoch != a.Epoch || !r.Sealed || r.Undos != 1 || r.Writes != 2 {
		t.Fatal(r, err)
	}
	if err = store.WithActive(ctx, a.Directory, func(db *store.Store) error {
		for _, scope := range []string{a.Scope, b.Scope} {
			batch, e := db.PolicyBatch(ctx, scope, 2)
			if e != nil {
				return e
			}
			if len(batch.Events) != 1 || batch.Events[0].Scope != scope || batch.Events[0].Revision != 1 {
				t.Fatalf("scope %s: %+v", scope, batch)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
