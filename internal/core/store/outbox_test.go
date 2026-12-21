package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func emit(t testing.TB, s *Store, scope string, n int) Event {
	t.Helper()
	q, p := inputs()
	q.Scope, q.Token, q.Base = scope, fmt.Sprint(n), int64(n-1)
	q.Candidate = []byte(fmt.Sprint("settings", n))
	p.Generation = int64(n)
	if n > 1 {
		p.Previous = []byte(fmt.Sprint("target", n-1))
	}
	p.Target = []byte(fmt.Sprint("target", n))
	s.now = func() time.Time { return at(1) }
	r, ok, err := s.Admit(t.Context(), q, p)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	e := fact(r, 3, p.Target)
	e.Generation = p.Generation
	move(t, s, r.ID, op.Resolve, e, 4, op.Committed)
	return Event{r.ID, scope, int64(n)}
}

func TestOutboxRestartAndReceipts(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	a := emit(t, s, "home", 1)
	other := emit(t, s, "other", 1)
	b := emit(t, s, "home", 2)
	for _, bad := range []Event{b, {a.ID, "other", 1}, {b.ID, "home", 1}} {
		if err := s.Acknowledge(ctx, bad); !errors.Is(err, op.ErrConflict) {
			t.Fatal(bad, err)
		}
	}
	attempts := map[string]int{}
	receive := func(ctx context.Context, e Event) (string, error) {
		// Re-enter the DB from the callback. A held connection would deadlock.
		if _, err := s.Get(ctx, e.ID); err != nil {
			return "", err
		}
		attempts[e.ID]++
		if e == b && attempts[e.ID] == 1 {
			return "", context.DeadlineExceeded
		}
		return e.ID, nil
	}
	if n, err := s.DeliverPolicy(ctx, "home", 2, receive); n != 1 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	batch, err := s.PolicyBatch(ctx, "home", 1)
	if err != nil || batch.Cursor != 1 || batch.Watermark != 2 || len(batch.Events) != 1 || batch.Events[0] != b {
		t.Fatal(batch, err)
	}
	if n, err := s.DeliverPolicy(ctx, "home", 2, receive); err != nil || n != 1 || attempts[a.ID] != 1 || attempts[b.ID] != 2 {
		t.Fatal(n, err)
	}
	for _, e := range []Event{a, b, b, other} {
		if err := s.Acknowledge(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	count(t, s, "SELECT count(*) FROM outbox", 0)
	count(t, s, "SELECT watermark FROM streams WHERE stream='policy'", 3)
	c := emit(t, s, "home", 3)
	count(t, s, "SELECT sequence FROM outbox", 4)
	snap := filepath.Join(t.TempDir(), "snap")
	receipt, err := s.Backup(ctx, snap)
	if err != nil {
		t.Fatal(err)
	}
	clone := filepath.Join(t.TempDir(), "copy")
	if err = RestoreCopy(ctx, snap, clone, receipt); err != nil {
		t.Fatal(err)
	}
	batch, err = reopen(t, clone).PolicyBatch(ctx, "home", MaxBatch)
	if err != nil || batch.Cursor != 2 || batch.Watermark != 3 || len(batch.Events) != 1 || batch.Events[0] != c {
		t.Fatal(batch, err)
	}
}

func TestOutboxAtomicAckAndGap(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "data"))
	ctx := t.Context()
	a := emit(t, s, "home", 1)
	emit(t, s, "home", 2)
	for _, limit := range []int{0, MaxBatch + 1} {
		if _, err := s.PolicyBatch(ctx, "home", limit); err != op.ErrInvalid {
			t.Fatal(err)
		}
	}
	if n, err := s.DeliverPolicy(ctx, "home", 1, func(context.Context, Event) (string, error) { return "wrong", nil }); n != 0 || !errors.Is(err, op.ErrConflict) {
		t.Fatal(n, err)
	}
	if _, err := s.db.Exec("CREATE TRIGGER broken BEFORE INSERT ON streams BEGIN SELECT RAISE(ABORT,'broken'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.Acknowledge(ctx, a); err == nil {
		t.Fatal("cursor write should fail")
	}
	batch, err := s.PolicyBatch(ctx, "home", 1)
	if err != nil || batch.Cursor != 0 || len(batch.Events) != 1 || batch.Events[0] != a {
		t.Fatal(batch, err)
	}
	if _, err = s.db.Exec("DELETE FROM outbox WHERE sequence=1"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.PolicyBatch(ctx, "home", 1); err != ErrIntegrity {
		t.Fatal("gap not detected", err)
	}
}

func TestOutboxRestartRejectsLostEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	s := create(t, path)
	emit(t, s, "home", 1)
	if _, err := s.db.Exec("DELETE FROM outbox"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), path); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
}

func TestOutboxRejectsInconsistentPayload(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "live"))
	emit(t, s, "home", 1)
	// A permissive JSON decoder silently takes the second revision. A
	// dispatcher must reject any payload that would fail backup validation.
	if _, err := s.db.Exec(`UPDATE outbox SET payload='{"revision":2,"revision":1,"scope":"home","type":"policy.committed"}'`); err != nil {
		t.Fatal(err)
	}
	if batch, err := s.PolicyBatch(t.Context(), "home", MaxBatch); !errors.Is(err, ErrIntegrity) || len(batch.Events) != 0 {
		t.Fatal(batch, err)
	}
	count(t, s, "SELECT count(*) FROM outbox", 1)
}
