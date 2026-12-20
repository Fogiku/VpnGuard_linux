package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/events"
	op "vpnguard/internal/core/operation"
)

func subscriber(id string) Subscription {
	return Subscription{id, "home", ReplayLimits{3, 4096, time.Minute}, func(_ context.Context, consumer, profile string, _ bool) bool {
		return consumer == id && profile == "home"
	}}
}
func acknowledge(_ context.Context, d Delivery) (events.Position, error) { return d.Position(), nil }

func TestIndependentSubscriptions(t *testing.T) {
	ctx := t.Context()
	file := filepath.Join(t.TempDir(), "state.db")
	s := create(t, file)
	a := emit(t, s, "home", 1)
	emit(t, s, "other", 1)
	b := emit(t, s, "home", 2)
	for _, e := range []Event{a, b} {
		if err := s.Acknowledge(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	fast, slow := subscriber("first"), subscriber("second")
	initial := events.Position{ProfileID: "home"}
	pos := initial
	applied := 0
	receive := func(_ context.Context, d Delivery) (events.Position, error) {
		if d.Event == nil || d.Snapshot != nil || d.Reason != "" {
			t.Fatalf("unexpected delivery %+v", d)
		}
		n, apply, err := pos.Advance(*d.Event)
		if err != nil {
			t.Fatal(err)
		}
		if apply {
			applied++
			pos = n
		}
		return n, nil
	}
	// Durable projection committed but the reply never reached the publisher.
	ok, err := s.DeliverNext(ctx, fast, pos, func(c context.Context, d Delivery) (events.Position, error) {
		receive(c, d)
		return events.Position{}, context.DeadlineExceeded
	})
	if ok || !errors.Is(err, context.DeadlineExceeded) || pos.EventID != a.ID {
		t.Fatal(pos, ok, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, file)
	s.now = func() time.Time { return at(6) }
	for range 2 {
		if ok, err = s.DeliverNext(ctx, fast, pos, receive); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	if applied != 2 || pos.EventID != b.ID {
		t.Fatal(applied, pos)
	}
	if ok, err = s.DeliverNext(ctx, fast, pos, receive); ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err = s.DeliverNext(ctx, slow, initial, func(_ context.Context, d Delivery) (events.Position, error) {
		if d.Position().EventID != a.ID {
			t.Fatal(d)
		}
		return d.Position(), nil
	}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	count(t, s, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:first'", 2)
	count(t, s, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:second'", 1)
	count(t, s, "SELECT count(*) FROM outbox", 1)
}

func TestSubscriberSnapshotAndResume(t *testing.T) {
	ctx := t.Context()
	for _, reason := range []ResyncReason{PositionGap, AgeLimit, ByteLimit, EventLimit} {
		t.Run(string(reason), func(t *testing.T) {
			s := create(t, filepath.Join(t.TempDir(), "state.db"))
			emit(t, s, "home", 1)
			b := emit(t, s, "home", 2)
			s.now = func() time.Time { return at(10) }
			q := subscriber("subscriber")
			pos := events.Position{ProfileID: "home"}
			switch reason {
			case PositionGap:
				pos.Sequence = 1
				pos.EventID = "foreign"
			case AgeLimit:
				q.Limits.MaxAge = time.Second
			case ByteLimit:
				q.Limits.MaxBytes = 1
			case EventLimit:
				q.Limits.MaxEvents = 1
			}
			var c Event
			ok, err := s.DeliverNext(ctx, q, pos, func(_ context.Context, d Delivery) (events.Position, error) {
				if d.Reason != reason || d.Snapshot == nil || d.Snapshot.EventID != b.ID || string(d.Snapshot.Target) != "target2" {
					t.Fatal(d)
				}
				c = emit(t, s, "home", 3)
				pos = d.Position()
				return pos, nil
			})
			if !ok || err != nil {
				t.Fatal(ok, err)
			}
			if ok, err = s.DeliverNext(ctx, subscriber(q.Consumer), pos, func(_ context.Context, d Delivery) (events.Position, error) {
				if d.Event == nil || d.Event.EventID != c.ID || d.Event.Sequence != 3 {
					t.Fatal(d)
				}
				return d.Position(), nil
			}); !ok || err != nil {
				t.Fatal(ok, err)
			}
		})
	}
}

func TestSlowSubscriberAndAuthorization(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s := create(t, filepath.Join(t.TempDir(), "state.db"))
	emit(t, s, "home", 1)
	initial := events.Position{ProfileID: "home"}
	q := subscriber("slow")
	q.Allowed = nil
	denied := func(context.Context, Delivery) (events.Position, error) {
		t.Fatal("unauthorized delivery")
		return initial, nil
	}
	if ok, err := s.DeliverNext(ctx, q, initial, denied); ok || !errors.Is(err, ErrReadDenied) {
		t.Fatal(ok, err)
	}
	q.Allowed = func(_ context.Context, _, _ string, snap bool) bool { return !snap }
	q.Limits.MaxBytes = 1
	if ok, err := s.DeliverNext(ctx, q, initial, denied); ok || !errors.Is(err, ErrReadDenied) {
		t.Fatal(ok, err)
	}
	q = subscriber("slow")
	if ok, err := s.DeliverNext(ctx, q, initial, func(context.Context, Delivery) (events.Position, error) { return initial, nil }); ok || !errors.Is(err, op.ErrConflict) {
		t.Fatal(ok, err)
	}
	ready, unblock, done := make(chan events.Position, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := s.DeliverNext(ctx, q, initial, func(ctx context.Context, d Delivery) (events.Position, error) {
			ready <- d.Position()
			select {
			case <-ctx.Done():
				return initial, ctx.Err()
			case <-unblock:
				return d.Position(), nil
			}
		})
		done <- err
	}()
	var first events.Position
	select {
	case first = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	emit(t, s, "home", 2)
	for _, item := range []struct {
		q     Subscription
		after events.Position
	}{{subscriber("fast"), initial}, {q, initial}, {q, first}} {
		if ok, err := s.DeliverNext(ctx, item.q, item.after, acknowledge); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	close(unblock)
	if err := <-done; !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	count(t, s, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:slow'", 2)
}

func TestSubscriberCursorRestart(t *testing.T) {
	ctx := t.Context()
	file := filepath.Join(t.TempDir(), "state.db")
	s := create(t, file)
	a := emit(t, s, "home", 1)
	q := subscriber("reader")
	initial := events.Position{ProfileID: q.Profile}
	if ok, err := s.DeliverNext(ctx, q, initial, acknowledge); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, file)
	pos := events.Position{ProfileID: q.Profile, Sequence: 1, EventID: a.ID}
	if ok, err := s.DeliverNext(ctx, q, pos, acknowledge); ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := s.DeliverNext(ctx, q, initial, func(_ context.Context, d Delivery) (events.Position, error) {
		if d.Reason != PositionGap || d.Snapshot == nil || d.Position() != pos {
			t.Fatal(d)
		}
		return pos, nil
	}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := s.db.Exec("UPDATE streams SET watermark=2 WHERE stream=?", q.key()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if bad, err := Open(ctx, file); !errors.Is(err, ErrIntegrity) {
		if bad != nil {
			bad.Close()
		}
		t.Fatalf("invalid position accepted %v", err)
	}
}
