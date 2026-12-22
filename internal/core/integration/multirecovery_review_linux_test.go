package integration

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
)

func unresolvedGroup(t *testing.T, n int) (groupLab, *store.Store, multi.Reader, op.Record) {
	t.Helper()
	g := limitsLab(t, "")
	db := g.open(t)
	r := g.start(t, db, n)
	g.fault = "missing"
	if got, err := g.recover(t, db); !errors.Is(err, recovery.ErrPending) || got.Unresolved != 1 {
		t.Fatal(got, err)
	}
	g.fault = ""
	r, err := db.Get(t.Context(), r.ID)
	if err != nil || r.Phase != op.Recovery {
		t.Fatal(r, err)
	}
	return g, db, multi.Reader{Scope: "home", Epoch: 7, Journal: db, Executor: g.limitSimulator}, r
}

func approveOnly(want multi.Decision) func(context.Context, multi.Decision) error {
	return func(_ context.Context, got multi.Decision) error {
		if got != want {
			return op.ErrConflict
		}
		return nil
	}
}

func TestMultiRecoveryReviewBlocksUncertain(t *testing.T) {
	g, db, rd, r := unresolvedGroup(t, 2)
	ctx := t.Context()
	valid, err := rd.Review(ctx, r.ID)
	if err != nil || valid.Decision().Action != multi.RequestCancel {
		t.Fatal(valid, err)
	}
	for _, tc := range []struct {
		fault  string
		reason multi.Reason
		name   string
	}{
		{"stale", multi.Stale, ""}, {"missing", multi.Incomplete, ""}, {"third", multi.Diverged, "c"},
		{"owner", multi.WrongOwner, "c"}, {"swapped", multi.WrongOperation, "b"}, {"unsealed", multi.Unfenced, "b"},
		{"gap", multi.OutOfOrder, "b"}, {"wrong-target", multi.WrongTarget, "b"}, {"bad-preimage", multi.WrongPreimage, "a"},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			g.fault = tc.fault
			var issue *multi.Issue
			invalid, err := rd.Review(ctx, r.ID)
			if !errors.As(err, &issue) || issue.Reason != tc.reason || issue.Resource != tc.name || invalid != (multi.Review{}) {
				t.Fatal(invalid, issue, err)
			}
			// A valid earlier proposal cannot override a current mismatch.
			if _, err := rd.Resolve(ctx, valid, approveOnly(valid.Decision())); !errors.As(err, &issue) || issue.Reason != tc.reason {
				t.Fatal(issue, err)
			}
			if after, err := db.Get(ctx, r.ID); err != nil || !reflect.DeepEqual(after, r) || len(g.undos) != 0 {
				t.Fatal(after, err, g.undos)
			}
		})
	}
	// Even a different legal prefix cannot be approved by an earlier review.
	g.fault = "shorter"
	if _, err := rd.Resolve(ctx, valid, approveOnly(valid.Decision())); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	g.fault = ""
	if phase, err := rd.Resolve(ctx, valid, approveOnly(valid.Decision())); err != nil || phase != op.Compensating || len(g.undos) != 0 {
		t.Fatal(phase, err, g.undos)
	}
	g.fault = "no-progress"
	if got, err := g.recover(t, db); !errors.Is(err, recovery.ErrPending) || got.Unresolved != 1 {
		t.Fatal(got, err)
	}
	advice, err := rd.Review(ctx, r.ID)
	if err != nil || advice.Decision().Action != multi.ResumeUndo {
		t.Fatal(advice, err)
	}
	if _, err := rd.Resolve(ctx, advice, approveOnly(advice.Decision())); !errors.Is(err, op.ErrInvalid) {
		t.Fatal(err)
	}
	g.fault = ""
	if got, err := g.recover(t, db); err != nil || got.Compensated != 1 || !slices.Equal(g.undos, []string{"b", "a"}) {
		t.Fatal(got, err, g.undos)
	}
}

func TestMultiRecoveryReviewConfirm(t *testing.T) {
	for _, n := range []int{0, 3} {
		g, db, rd, r := unresolvedGroup(t, n)
		ctx := t.Context()
		v, err := rd.Review(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		want, phase, events := multi.ConfirmPrevious, op.Compensated, 0
		if n == 3 {
			want, phase, events = multi.ConfirmTarget, op.Committed, 1
		}
		d := v.Decision()
		if d.Action != want || d.Applied != n || d.Total != 3 || d.ID != r.ID || d.Scope != "home" || d.Epoch != 7 || d.Generation != 2 {
			t.Fatal(d)
		}
		if _, err := rd.Resolve(ctx, v, nil); !errors.Is(err, op.ErrInvalid) {
			t.Fatal(err)
		}
		denied := errors.New("not authorized")
		if _, err := rd.Resolve(ctx, v, func(context.Context, multi.Decision) error { return denied }); !errors.Is(err, denied) {
			t.Fatal(err)
		}
		if after, err := db.Get(ctx, r.ID); err != nil || !reflect.DeepEqual(after, r) {
			t.Fatal(after, err)
		}
		if got, err := rd.Resolve(ctx, v, approveOnly(d)); err != nil || got != phase {
			t.Fatal(got, err)
		}
		if _, err := rd.Resolve(ctx, v, approveOnly(d)); !errors.Is(err, op.ErrConflict) {
			t.Fatal(err)
		}
		if b, err := db.PolicyBatch(ctx, "home", 4); err != nil || len(b.Events) != events || len(g.undos) != 0 {
			t.Fatal(b, err, g.undos)
		}
	}
}

// A different owner of the journal wins the race after the final read and
// before publication. ResolvePending must compare the complete checkpoint.
type changedGroupJournal struct{ *store.Store }

func (j changedGroupJournal) ResolvePending(ctx context.Context, r op.Record, fact op.Evidence) (op.Record, error) {
	if _, err := j.CancelPending(ctx, r); err != nil {
		return op.Record{}, err
	}
	return j.Store.ResolvePending(ctx, r, fact)
}

func TestMultiRecoveryReviewCheckpointRace(t *testing.T) {
	g, db, rd, r := unresolvedGroup(t, 3)
	ctx := t.Context()
	rd.Journal = changedGroupJournal{db}
	v, err := rd.Review(ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rd.Resolve(ctx, v, approveOnly(v.Decision())); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	if next, err := db.Get(ctx, r.ID); err != nil || next.Phase != op.Compensating || !next.Cancelled || len(g.undos) != 0 {
		t.Fatal(next, err, g.undos)
	}
	if b, err := db.PolicyBatch(ctx, "home", 4); err != nil || len(b.Events) != 0 {
		t.Fatal(b, err)
	}
}

func resumeReviewAndCrash(t *testing.T, g groupLab, db *store.Store) {
	t.Helper()
	ctx := t.Context()
	r, ok, err := db.Lookup(ctx, g.q)
	if err != nil || !ok {
		t.Fatal(r, ok, err)
	}
	rd := multi.Reader{Scope: "home", Epoch: 7, Journal: db, Executor: g.limitSimulator}
	v, err := rd.Review(ctx, r.ID)
	if err != nil || v.Decision().Action != multi.RequestCancel {
		t.Fatal(v, err)
	}
	if phase, err := rd.Resolve(ctx, v, approveOnly(v.Decision())); err != nil || phase != op.Compensating || len(g.undos) != 0 {
		t.Fatal(phase, err, g.undos)
	}
	g.cut("review-cancelled")
}

func TestMultiRecoveryReviewExpiredTargetCrash(t *testing.T) {
	ctx := t.Context()
	g := limitsLab(t, "")
	db := g.open(t)
	g.q.Deadline = time.Now().Add(time.Second)
	r := g.start(t, db, 3)
	<-time.After(time.Until(r.Request.Deadline))
	// All writes happened but the command expired before publication.
	// Automatic recovery must neither commit nor reverse the group.
	if got, err := g.recover(t, db); !errors.Is(err, recovery.ErrPending) || got.Unresolved != 1 || len(g.undos) != 0 {
		t.Fatal(got, err, g.undos)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{"review-cancelled", "undo-c", "undo-b"} {
		g.crash(t, point)
	}
	db = g.open(t)
	if current, err := db.Get(ctx, r.ID); err != nil || !current.Cancelled || current.Phase != op.Compensating {
		t.Fatal(current, err)
	}
	if got, err := g.recover(t, db); err != nil || got.Compensated != 1 || !slices.Equal(g.undos, []string{"a"}) {
		t.Fatal(got, err, g.undos)
	}
	if b, err := db.PolicyBatch(ctx, "home", 4); err != nil || len(b.Events) != 0 {
		t.Fatal(b, err)
	}
	if replay, created, err := db.Admit(ctx, g.q, g.plan); err != nil || created || replay.ID != r.ID || replay.Phase != op.Compensated {
		t.Fatal(replay, created, err)
	}
}
