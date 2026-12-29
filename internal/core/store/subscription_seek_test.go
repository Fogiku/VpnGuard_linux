package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"vpnguard/contracts/events"
	op "vpnguard/internal/core/operation"
)

// seedSeekQueue leaves the first commit acknowledged by the subscriber and
// the second pending. Compensations consume generations but no revisions.
func seedSeekQueue(t testing.TB, n int) (*Store, Subscription, events.Position, events.Position) {
	t.Helper()
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "seek.db"))
	req, plan := inputs()
	for i := range n {
		req.Token, plan.Generation = fmt.Sprintf("cancel-%d", i), int64(2*i+1)
		r, created, err := s.Admit(ctx, req, plan)
		if err != nil || !created {
			t.Fatal(i, created, err)
		}
		move(t, s, r.ID, op.Cancel, op.Evidence{}, 2, op.Compensated)
	}
	commit := func(gen int64) events.Position {
		req.Token, plan.Generation = fmt.Sprintf("commit-%d", gen), gen
		r, created, err := s.Admit(ctx, req, plan)
		if err != nil || !created {
			t.Fatal(created, err)
		}
		start := 3 + int(req.Base)*3
		move(t, s, r.ID, op.Claim, op.Evidence{}, start, op.Applying)
		move(t, s, r.ID, op.Resolve, fact(r, start+1, plan.Target), start+2, op.Committed)
		return events.Position{ProfileID: req.Scope, Sequence: req.Base + 1, EventID: r.ID}
	}
	first := commit(int64(2*n + 1))
	sub := subscriber("seek")
	if ok, err := s.DeliverNext(ctx, sub, events.Position{ProfileID: req.Scope}, acknowledge); !ok || err != nil {
		t.Fatal(ok, err)
	}
	req.Base, req.Candidate = 1, []byte("settings-two")
	plan.Previous, plan.Target = plan.Target, []byte("target-two")
	second := commit(int64(2*n + 21))
	return s, sub, first, second
}

func TestSubscriberSeekCompensationsAndLostAck(t *testing.T) {
	s, sub, first, second := seedSeekQueue(t, 5)
	ctx := t.Context()
	// Reject a valid event ID for a different profile or another revision.
	other := emit(t, s, "other", 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, s.path)
	for _, id := range []string{other.ID, second.EventID} {
		forged := first
		forged.EventID = id
		d, _, err := s.pendingDelivery(ctx, sub, forged)
		if err != nil || d.Reason != PositionGap || d.Snapshot == nil || d.Position() != second {
			t.Fatal(d, err)
		}
	}
	for _, pos := range []events.Position{first, second} {
		d, cursor, err := s.pendingDelivery(ctx, sub, pos)
		if err != nil || cursor != 1 || d.Event == nil || d.Position() != second || d.Event.Generation != 31 {
			t.Fatal(d, cursor, err)
		}
	}
	if ok, err := s.DeliverNext(ctx, sub, second, func(_ context.Context, d Delivery) (events.Position, error) {
		if d.Event == nil {
			t.Fatal("missing replay")
		}
		next, apply, err := second.Advance(*d.Event)
		if apply {
			t.Fatal("lost ACK reapplied the projection")
		}
		return next, err
	}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := s.DeliverNext(ctx, sub, second, acknowledge); ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestSubscriberRejectInvalidSeekGeneration(t *testing.T) {
	s, sub, first, _ := seedSeekQueue(t, 2)
	if _, err := s.db.Exec("UPDATE operations SET generation=? WHERE id=?", events.MaxCounter+1, first.EventID); err != nil {
		t.Fatal(err)
	}
	if d, _, err := s.pendingDelivery(t.Context(), sub, first); err != ErrIntegrity || d != (Delivery{}) {
		t.Fatal(d, err)
	}
}

func BenchmarkSubscriberSeek(b *testing.B) {
	for _, n := range []int{0, 512} {
		b.Run(fmt.Sprintf("compensations-%d", n), func(b *testing.B) {
			s, sub, first, second := seedSeekQueue(b, n)
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				d, _, err := s.pendingDelivery(ctx, sub, first)
				if err != nil || d.Event == nil || d.Position() != second {
					b.Fatal(d, err)
				}
			}
		})
	}
}
