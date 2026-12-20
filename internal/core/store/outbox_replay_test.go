package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func TestOutboxReplayLimits(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	ctx := t.Context()
	limits := ReplayLimits{2, 1024, 6 * time.Second}
	for _, bad := range []ReplayLimits{{0, 1, 1}, {MaxBatch + 1, 1, 1}, {1, 0, 1}, {1, 1, 0}} {
		if _, err := s.CatchUpPolicy(ctx, "home", 0, bad); err != op.ErrInvalid {
			t.Fatal(bad, err)
		}
	}
	if _, err := s.CatchUpPolicy(ctx, "home", -1, limits); err != op.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := s.CatchUpPolicy(ctx, "unregistered", 0, limits); err != op.ErrInvalid {
		t.Fatal(err)
	}
	baseline, err := s.CatchUpPolicy(ctx, "home", 1, limits)
	if err != nil || baseline.Reason != PositionGap || baseline.Snapshot == nil || baseline.Snapshot.TargetDigest != op.Digest([]byte("old")) || baseline.Watermark != 0 {
		t.Fatal(baseline, err)
	}
	if err = s.AcknowledgeSnapshot(ctx, *baseline.Snapshot); err != nil {
		t.Fatal(err)
	}

	a := emit(t, s, "home", 1)
	b := emit(t, s, "home", 2)
	if err = s.db.QueryRow("SELECT sum(length(cast(event_id AS blob))+length(cast(payload AS blob))) FROM outbox").Scan(&limits.MaxBytes); err != nil {
		t.Fatal(err)
	}
	emit(t, s, "other", 1)
	s.now = func() time.Time { return at(10) }
	// Simultaneous equality at all three limits still permits replay.
	page, err := s.CatchUpPolicy(ctx, "home", 0, limits)
	if err != nil || page.Snapshot != nil || page.Reason != "" || !slices.Equal(page.Events, []Event{a, b}) {
		t.Fatal(page, err)
	}
	for _, tc := range []struct {
		limits ReplayLimits
		reason ResyncReason
	}{
		{ReplayLimits{1, limits.MaxBytes, limits.MaxAge}, EventLimit},
		{ReplayLimits{2, limits.MaxBytes - 1, limits.MaxAge}, ByteLimit},
		{ReplayLimits{2, limits.MaxBytes, limits.MaxAge - time.Nanosecond}, AgeLimit},
	} {
		p, err := s.CatchUpPolicy(ctx, "home", 0, tc.limits)
		if err != nil || p.Reason != tc.reason || p.Snapshot == nil || len(p.Events) != 0 ||
			p.Snapshot.EventID != b.ID || p.Snapshot.Scope != b.Scope || p.Snapshot.Watermark != b.Revision ||
			p.Snapshot.Generation != 2 || !p.Snapshot.CommittedAt.Equal(at(4)) || string(p.Snapshot.Candidate) != "settings2" || string(p.Snapshot.Target) != "target2" {
			t.Fatal(tc.reason, p, err)
		}
	}
	count(t, s, "SELECT count(*) FROM outbox", 3)
}

func TestOutboxReplayRestartAndConcurrentChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	ctx := t.Context()
	limits := ReplayLimits{1, 1024, time.Minute}
	a := emit(t, s, "home", 1)
	other := emit(t, s, "other", 1)
	b := emit(t, s, "home", 2)
	writer := reopen(t, path)
	// The age check runs after reading the watermark but before reading
	// Applied. Commit through a second connection at exactly that point.
	var c Event
	s.now = func() time.Time {
		c = emit(t, writer, "home", 3)
		return at(80)
	}
	p, err := s.CatchUpPolicy(ctx, "home", 0, ReplayLimits{2, 1024, time.Minute})
	if err != nil || p.Reason != AgeLimit || p.Snapshot == nil || p.Snapshot.EventID != b.ID ||
		p.Snapshot.Watermark != 2 || string(p.Snapshot.Target) != "target2" {
		t.Fatal(p, err)
	}
	snap := *p.Snapshot
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	if err = s.AcknowledgeSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	if err = s.AcknowledgeSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM outbox", 2)
	count(t, s, "SELECT watermark FROM streams WHERE stream='policy'", 4)
	page, err := s.CatchUpPolicy(ctx, "other", 0, limits)
	if err != nil || !slices.Equal(page.Events, []Event{other}) {
		t.Fatal(page, err)
	}
	for _, after := range []int64{a.Revision, 4} {
		gap, err := s.CatchUpPolicy(ctx, "home", after, limits)
		if err != nil || gap.Reason != PositionGap || gap.Snapshot == nil || gap.Snapshot.Cursor != 2 || gap.Snapshot.Watermark != 3 || gap.Snapshot.EventID != c.ID {
			t.Fatal(gap, err)
		}
	}
	page, err = s.CatchUpPolicy(ctx, "home", snap.Watermark, limits)
	if err != nil || page.Cursor != 2 || page.Watermark != 3 || !slices.Equal(page.Events, []Event{c}) {
		t.Fatal(page, err)
	}
	if err = s.Acknowledge(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeSnapshot(ctx, snap); err != op.ErrConflict {
		t.Fatal(err)
	}
	page, err = s.CatchUpPolicy(ctx, "home", 3, limits)
	if err != nil || page.Cursor != 3 || page.Watermark != 3 || page.Snapshot != nil || len(page.Events) != 0 {
		t.Fatal(page, err)
	}
}

func TestOutboxSnapshotRejectsChangedReceiptAndCursor(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	ctx := t.Context()
	a := emit(t, s, "home", 1)
	emit(t, s, "home", 2)
	other := emit(t, s, "other", 1)
	p, err := s.CatchUpPolicy(ctx, "home", 0, ReplayLimits{1, 1024, time.Minute})
	if err != nil || p.Snapshot == nil {
		t.Fatal(p, err)
	}
	for _, change := range []func(*PolicySnapshot){
		func(x *PolicySnapshot) { x.EventID = other.ID },
		func(x *PolicySnapshot) { x.Scope = other.Scope },
		func(x *PolicySnapshot) { x.Cursor++ },
		func(x *PolicySnapshot) { x.Watermark++ },
		func(x *PolicySnapshot) { x.Watermark-- },
		func(x *PolicySnapshot) { x.Generation++ },
		func(x *PolicySnapshot) { x.CommittedAt = at(5) },
		func(x *PolicySnapshot) { x.Target = []byte("changed") },
		func(x *PolicySnapshot) { x.TargetDigest = "changed" },
		func(x *PolicySnapshot) { x.Candidate = nil },
	} {
		bad := *p.Snapshot
		change(&bad)
		if err = s.AcknowledgeSnapshot(ctx, bad); !errors.Is(err, op.ErrConflict) {
			t.Fatal(bad, err)
		}
	}
	if err = s.AcknowledgeSnapshot(ctx, PolicySnapshot{}); err != op.ErrInvalid {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM outbox", 3)
	if err = s.Acknowledge(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeSnapshot(ctx, *p.Snapshot); err != op.ErrConflict {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM outbox", 2)
	count(t, s, "SELECT watermark FROM streams WHERE stream='ack.policy:home'", 1)
}

func TestOutboxSnapshotFullRollsBack(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	emit(t, s, "home", 1)
	emit(t, s, "home", 2)
	limits := ReplayLimits{1, 1024, time.Minute}
	p, err := s.CatchUpPolicy(ctx, "home", 0, limits)
	if err != nil || p.Snapshot == nil {
		t.Fatal(p, err)
	}
	// Fail the cursor write after deleting the covered prefix.
	_, err = s.db.Exec(`CREATE TEMP TRIGGER allocate_on_ack BEFORE INSERT ON main.streams
 BEGIN INSERT INTO revisions VALUES ('stress',0,'x','a',hex(zeroblob(1048576)),'x'); END;`)
	if err != nil {
		t.Fatal(err)
	}
	var pages int
	if err = s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(fmt.Sprintf("PRAGMA max_page_count=%d", pages)); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeSnapshot(ctx, *p.Snapshot); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	count(t, s, "SELECT count(*) FROM outbox", 2)
	again, err := s.CatchUpPolicy(ctx, "home", 0, limits)
	if err != nil || !reflect.DeepEqual(p, again) {
		t.Fatal(again, err)
	}
	if err = s.AcknowledgeSnapshot(ctx, *again.Snapshot); err != nil {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM outbox", 0)
}

func TestOutboxSnapshotMissingPrefix(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	ctx := t.Context()
	for i := 1; i <= MaxBatch+1; i++ {
		emit(t, s, "home", i)
	}
	p, err := s.CatchUpPolicy(ctx, "home", 0, ReplayLimits{MaxBatch, 1 << 20, time.Minute})
	if err != nil || p.Reason != EventLimit || p.Snapshot == nil || p.Snapshot.Watermark != MaxBatch+1 || len(p.Events) != 0 {
		t.Fatal(p, err)
	}
	// A gap in SQLite itself is corruption, distinct from a receiver gap.
	if _, err = s.db.Exec("DELETE FROM outbox WHERE sequence=2"); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeSnapshot(ctx, *p.Snapshot); err != ErrIntegrity {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM outbox", MaxBatch)
	count(t, s, "SELECT count(*) FROM streams WHERE stream='ack.policy:home'", 0)
}

func TestOutboxSnapshotRejectsCorruptState(t *testing.T) {
	for _, query := range []string{
		"UPDATE revisions SET created_utc='malformed' WHERE revision=1",
		"UPDATE revisions SET candidate_digest='changed' WHERE revision=1",
		"UPDATE checkpoints SET body=x'22'",
		"DELETE FROM applied",
	} {
		s := create(t, filepath.Join(t.TempDir(), "core.db"))
		emit(t, s, "home", 1)
		if _, err := s.db.Exec(query); err != nil {
			t.Fatal(err)
		}
		if p, err := s.CatchUpPolicy(t.Context(), "home", 2, ReplayLimits{1, 1024, time.Minute}); err != ErrIntegrity || p.Snapshot != nil {
			t.Fatal(query, p, err)
		}
		count(t, s, "SELECT count(*) FROM outbox", 1)
	}
}
