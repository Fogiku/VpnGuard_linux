package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"vpnguard/contracts/events"
)

func subscriberPosition(e Event) events.Position {
	return events.Position{ProfileID: e.Scope, Sequence: e.Revision, EventID: e.ID}
}

// The receiver owns its projection independently of the Core backup. Exercise
// the same deduplication check both before and after restoring Core.
func receiveEvent(t *testing.T, s *Store, q Subscription, pos events.Position, want Event, apply bool) events.Position {
	t.Helper()
	var next events.Position
	ok, err := s.DeliverNext(t.Context(), q, pos, func(_ context.Context, d Delivery) (events.Position, error) {
		if d.Event == nil || d.Snapshot != nil || d.Reason != "" || d.Position() != subscriberPosition(want) {
			t.Fatal("wrong replay", d.Position(), want)
		}
		n, changed, err := pos.Advance(*d.Event)
		if err != nil || changed != apply {
			t.Fatal("wrong projection", n, changed, err)
		}
		next = n
		return n, nil
	})
	if err != nil || !ok {
		t.Fatal(q.Consumer, q.Profile, ok, err)
	}
	return next
}

func TestBackupSubscriberRecovery(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "live")
	s := create(t, path)
	if _, err := s.db.Exec("PRAGMA wal_autocheckpoint=0"); err != nil {
		t.Fatal(err)
	}
	a := emit(t, s, "home", 1)
	x := emit(t, s, "other", 1)
	b := emit(t, s, "home", 2)
	for _, e := range []Event{a, x, b} {
		if err := s.Acknowledge(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	fast, slow, other := subscriber("reader"), subscriber("archive"), subscriber("reader")
	other.Profile = "other"
	other.Allowed = func(_ context.Context, id, profile string, _ bool) bool { return id == "reader" && profile == "other" }
	initial := events.Position{ProfileID: "home"}
	first := receiveEvent(t, s, fast, initial, a, true)
	second := receiveEvent(t, s, fast, first, b, true)
	lagging := receiveEvent(t, s, slow, initial, a, true)
	foreign := receiveEvent(t, s, other, events.Position{ProfileID: "other"}, x, true)
	c := emit(t, s, "home", 3)
	backup := filepath.Join(dir, "sealed")
	var receipt Receipt
	var projected events.Position
	ok, err := s.DeliverNext(ctx, fast, second, func(ctx context.Context, d Delivery) (events.Position, error) {
		if d.Event == nil || d.Position() != subscriberPosition(c) {
			t.Fatal(d)
		}
		pos, changed, err := second.Advance(*d.Event)
		if err != nil || !changed {
			t.Fatal(pos, changed, err)
		}
		projected = pos
		// Both the subscriber reply and the dispatcher ACK are outstanding
		// when SQLite captures this cut, including uncheckpointed WAL pages.
		receipt, err = s.Backup(ctx, backup)
		if err != nil {
			t.Fatal(err)
		}
		return events.Position{}, context.DeadlineExceeded
	})
	if ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(ok, err)
	}
	if err = s.Acknowledge(ctx, c); err != nil {
		t.Fatal(err)
	}
	receiveEvent(t, s, fast, projected, c, false)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	migrated := filepath.Join(dir, "migrated")
	v3, err := MigrateCopy(ctx, backup, migrated, receipt)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		version int
		source  string
		receipt Receipt
	}{{2, backup, receipt}, {3, migrated, v3}} {
		t.Run(fmt.Sprintf("schema%d", tc.version), func(t *testing.T) {
			clone := filepath.Join(t.TempDir(), "restored")
			if err := RestoreCopy(ctx, tc.source, clone, tc.receipt); err != nil {
				t.Fatal(err)
			}
			db := reopen(t, clone)
			count(t, db, "PRAGMA user_version", tc.version)
			count(t, db, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:reader'", 2)
			count(t, db, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:archive'", 1)
			count(t, db, "SELECT watermark FROM streams WHERE stream='subscriber.policy:other:reader'", 1)
			batch, err := db.PolicyBatch(ctx, "home", MaxBatch)
			if err != nil || batch.Cursor != 2 || batch.Watermark != 3 || !slices.Equal(batch.Events, []Event{c}) {
				t.Fatal(batch, err)
			}
			if err = db.Acknowledge(ctx, c); err != nil {
				t.Fatal(err)
			}
			count(t, db, "SELECT count(*) FROM outbox", 0)
			f := receiveEvent(t, db, fast, projected, c, false)
			// A second receiver lost its local projection. Its own profile's
			// snapshot is required even though it shares the fast consumer ID.
			resynced, err := db.DeliverNext(ctx, other, events.Position{ProfileID: "other"}, func(_ context.Context, d Delivery) (events.Position, error) {
				if d.Snapshot == nil || d.Reason != PositionGap || d.Position() != foreign || d.Snapshot.Cursor != 1 {
					t.Fatal(d)
				}
				return d.Position(), nil
			})
			if !resynced || err != nil {
				t.Fatal(resynced, err)
			}
			archive := slow
			archive.Limits.MaxEvents = 1
			var next Event
			var archived events.Position
			ok, err := db.DeliverNext(ctx, archive, lagging, func(_ context.Context, d Delivery) (events.Position, error) {
				if d.Snapshot == nil || d.Reason != EventLimit || d.Snapshot.Cursor != 1 || d.Position() != projected || string(d.Snapshot.Target) != "target3" {
					t.Fatal(d)
				}
				// A later commit must survive the delayed snapshot acknowledgement.
				next = emit(t, db, "home", 4)
				archived = d.Position()
				return archived, nil
			})
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			f = receiveEvent(t, db, fast, f, next, true)
			archived = receiveEvent(t, db, archive, archived, next, true)
			y := emit(t, db, "other", 2)
			o := receiveEvent(t, db, other, foreign, y, true)
			for _, e := range []Event{next, y} {
				if err = db.Acknowledge(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			db = reopen(t, clone)
			for _, check := range []struct {
				q   Subscription
				pos events.Position
			}{{fast, f}, {slow, archived}, {other, o}} {
				if ok, err := db.DeliverNext(ctx, check.q, check.pos, acknowledge); err != nil || ok {
					t.Fatal("unexpected repeat", check.q.Consumer, ok, err)
				}
			}
			count(t, db, "SELECT count(*) FROM outbox", 0)
			count(t, db, "SELECT count(*) FROM operations", 6)
			count(t, db, "SELECT watermark FROM streams WHERE stream='policy'", 6)
			if _, err = db.Backup(ctx, filepath.Join(t.TempDir(), "continued")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBackupRejectsCorruptReplay(t *testing.T) {
	for name, query := range map[string]string{
		"missing consumer": "UPDATE streams SET stream='subscriber.policy:home:' WHERE stream='subscriber.policy:home:reader'",
		"extra component":  "UPDATE streams SET stream='subscriber.policy:home:x:reader' WHERE stream='subscriber.policy:home:reader'",
		"unknown stream":   "UPDATE streams SET stream='subscrber.policy:home:reader' WHERE stream='subscriber.policy:home:reader'",
		"damaged payload":  "UPDATE outbox SET payload='{}'",
		"wrong generation": "UPDATE operations SET generation=123 WHERE base_revision=0",
		"missing commit":   "UPDATE operations SET action='wrong' WHERE base_revision=0",
		"wrong timestamp":  "UPDATE revisions SET created_utc='invalid' WHERE revision=1",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			live := filepath.Join(dir, "live")
			s := create(t, live)
			a := emit(t, s, "home", 1)
			emit(t, s, "home", 2)
			if err := s.Acknowledge(ctx, a); err != nil {
				t.Fatal(err)
			}
			receiveEvent(t, s, subscriber("reader"), events.Position{ProfileID: "home"}, a, true)
			if _, err := s.db.Exec(query); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "snapshot")
			if _, err := s.Backup(ctx, out); !errors.Is(err, ErrIntegrity) {
				t.Fatal("published corrupt snapshot", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			// A matching byte receipt cannot replace logical validation.
			data, err := os.ReadFile(live)
			if err != nil {
				t.Fatal(err)
			}
			r := Receipt{Bytes: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
			if err = RestoreCopy(ctx, live, out, r); !errors.Is(err, ErrIntegrity) {
				t.Fatal("restored corrupt data", err)
			}
			if _, err = os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		})
	}
}
