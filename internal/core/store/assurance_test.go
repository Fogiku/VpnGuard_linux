package store

import (
	"errors"
	"math"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func TestCompensationOwnsReturnGeneration(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	r := accept(t, s)
	move(t, s, r.ID, op.Cancel, op.Evidence{}, 2, op.Compensated)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	h, err := s.LoadHead(ctx, "home", r.Plan.Previous)
	if err != nil || h.Generation != r.Plan.Generation+1 {
		t.Fatal(h, err)
	}
	q, p := inputs()
	q.Token = "next"
	p.Generation = math.MaxInt64
	if _, ok, err := s.Admit(ctx, q, p); ok || !errors.Is(err, op.ErrInvalid) {
		t.Fatal("no room for a compensating generation", ok, err)
	}
	p.Generation = h.Generation
	if _, ok, err := s.Admit(ctx, q, p); ok || !errors.Is(err, op.ErrConflict) {
		t.Fatal("reused the generation of the rollback", ok, err)
	}
	p.Generation++
	if _, ok, err := s.Admit(ctx, q, p); !ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestFinalJournalTimeCheck(t *testing.T) {
	for _, tc := range []struct {
		name       string
		begin, end int
		phase      op.Phase
		want       error
	}{
		{"late-claim", 39, 40, op.Applying, op.ErrExpired},
		{"expired-target", 6, 15, op.Committed, op.ErrExpired},
		{"expired-rollback", 6, 15, op.Compensated, op.ErrExpired},
		{"command-deadline", 39, 40, op.Committed, op.ErrExpired},
		{"clock-backwards", 6, 5, op.Committed, op.ErrInvalid},
		{"rollback-after-deadline", 39, 40, op.Compensated, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := create(t, filepath.Join(t.TempDir(), "core.db"))
			r := accept(t, s)
			action, expectedAudit := op.Resolve, 2
			if tc.phase == op.Applying {
				action, expectedAudit = op.Claim, 1
			} else {
				r = move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
			}
			value := r.Plan.Target
			if tc.phase == op.Compensated {
				value = r.Plan.Previous
			}
			start := true
			s.now = func() time.Time {
				if start {
					start = false
					return at(tc.begin)
				}
				return at(tc.end)
			}
			next, err := s.Advance(ctx, r.ID, action, fact(r, tc.begin-1, value))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %s, %v, want %v", next.Phase, err, tc.want)
			}
			if tc.want == nil {
				if next.Phase != tc.phase {
					t.Fatal(next.Phase)
				}
				return
			}
			got, err := s.Get(ctx, r.ID)
			if err != nil || !reflect.DeepEqual(got, r) {
				t.Fatal("checkpoint changed", got, err)
			}
			count(t, s, "SELECT count(*) FROM reservations", 2)
			count(t, s, "SELECT count(*) FROM revisions WHERE revision>0", 0)
			count(t, s, "SELECT count(*) FROM applied", 0)
			count(t, s, "SELECT count(*) FROM outbox", 0)
			count(t, s, "SELECT count(*) FROM audit", expectedAudit)
		})
	}
}

func TestRepeatedMissingFactsKeepRecoveryCheckpoint(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	r = move(t, s, r.ID, op.Resolve, op.Evidence{}, 3, op.Recovery)
	s.now = func() time.Time { return at(5) }
	for range 10 {
		if err := s.CheckRecovery(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	count(t, s, "SELECT count(*) FROM audit", 3)
	count(t, s, "SELECT count(*) FROM reservations", 2)
	// Concurrent runtime reads do not share the startup shortcut.
	updated, err := s.ResolvePending(ctx, r, op.Evidence{})
	if err != nil || !updated.Updated.After(r.Updated) {
		t.Fatal(updated, err)
	}
	if err := s.CheckRecovery(ctx, r); !errors.Is(err, op.ErrConflict) {
		t.Fatal("ignored stale checkpoint", err)
	}
	if _, err := s.CancelPending(ctx, updated); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckRecovery(ctx, updated); !errors.Is(err, op.ErrConflict) {
		t.Fatal("ignored cancellation", err)
	}
}
