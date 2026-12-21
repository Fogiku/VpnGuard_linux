package store

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func TestDecisionAuditAndTransitionAreAtomic(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	r = move(t, s, r.ID, op.Resolve, op.Evidence{}, 3, op.Recovery)
	denied := errors.New("revoked")
	checks := 0
	j := ReviewedJournal{Store: s, Actor: "user_operator", GrantRevision: 1, Scope: r.Request.Scope, ID: r.ID, Action: "confirm_target", Recheck: func() error {
		checks++
		if checks == 2 {
			return denied
		}
		return nil
	}}
	s.now = func() time.Time { return at(6) }
	f := fact(r, 5, r.Plan.Target)
	if _, err := j.ResolvePending(ctx, r, f); !errors.Is(err, denied) {
		t.Fatalf("expected revocation at commit, got %v", err)
	}
	assertUnchanged := func() {
		t.Helper()
		if after, err := s.Get(ctx, r.ID); err != nil || !reflect.DeepEqual(after, r) {
			t.Fatal(after, err)
		}
		count(t, s, "SELECT count(*) FROM outbox", 0)
		count(t, s, "SELECT count(*) FROM applied", 0)
		count(t, s, "SELECT count(*) FROM audit", 3)
		count(t, s, "SELECT count(*) FROM reservations", 2)
	}
	assertUnchanged()
	if _, err := s.db.Exec("CREATE TEMP TRIGGER fail_decision BEFORE INSERT ON audit WHEN NEW.result GLOB 'recovery.v1:*' BEGIN SELECT RAISE(ABORT,'full'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.ResolvePending(ctx, r, f); err == nil {
		t.Fatal("commit without audit")
	}
	assertUnchanged()
	if _, err := s.db.Exec("DROP TRIGGER fail_decision"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.ResolvePending(ctx, r, fact(r, 5, r.Plan.Previous)); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	assertUnchanged()
	if n, err := j.ResolvePending(ctx, r, f); err != nil || n.Phase != op.Committed {
		t.Fatal(n, err)
	}
	count(t, s, "SELECT count(*) FROM audit", 5)
	count(t, s, "SELECT count(*) FROM outbox", 1)
}
