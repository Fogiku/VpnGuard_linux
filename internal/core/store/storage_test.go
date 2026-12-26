package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func TestStorageLimitsOnReplacementConnection(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	for range 2 {
		count(t, s, "PRAGMA max_page_count", maxDatabasePages)
		count(t, s, "PRAGMA wal_autocheckpoint", autoCheckpointFrames)
		count(t, s, "PRAGMA journal_size_limit", retainedWALBytes)
		u, err := s.Storage(t.Context())
		if err != nil || u.AdmissionBlocked() || u.Pages <= 0 || u.PageBytes <= 0 || u.MaxPages != maxDatabasePages {
			t.Fatal(u, err)
		}
		s.db.SetMaxIdleConns(0)
		s.db.SetMaxIdleConns(1)
	}
}

func TestStorageLastAdmissionCannotConsumeReserve(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	ctx := t.Context()
	u, err := s.Storage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	count(t, s, fmt.Sprintf("PRAGMA max_page_count=%d", u.Pages+recoveryPages+1), int(u.Pages)+recoveryPages+1)
	u, err = s.Storage(ctx)
	if err != nil || u.AdmissionBlocked() {
		t.Fatal(u, err)
	}
	q, p := inputs()
	q.Candidate = bytes.Repeat([]byte("x"), 64<<10)
	if _, ok, err := s.Admit(ctx, q, p); !errors.Is(err, ErrStoragePressure) || ok {
		t.Fatal(ok, err)
	}
	count(t, s, "SELECT count(*) FROM operations", 0)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT count(*) FROM audit", 0)
	count(t, s, "PRAGMA page_count", int(u.Pages))
}

func TestStorageReserveForRecovery(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	u, err := s.Storage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	count(t, s, fmt.Sprintf("PRAGMA max_page_count=%d", u.Pages+recoveryPages), int(u.Pages)+recoveryPages)
	u, err = s.Storage(ctx)
	if err != nil || !u.AdmissionBlocked() {
		t.Fatal(u, err)
	}
	if err = s.InitScope(ctx, "third", []byte("old")); !errors.Is(err, ErrStoragePressure) {
		t.Fatal(err)
	}
	q, p := inputs()
	q.Scope = "other"
	p.Resources = []string{"other"}
	if _, ok, err := s.Admit(ctx, q, p); !errors.Is(err, ErrStoragePressure) || ok {
		t.Fatal(ok, err)
	}
	// The guarded path must leave room for an effect already in flight.
	move(t, s, r.ID, op.Resolve, fact(r, 3, r.Plan.Target), 4, op.Committed)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	count(t, s, "SELECT count(*) FROM operations", 1)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT count(*) FROM outbox", 1)
	count(t, s, "SELECT count(*) FROM revisions WHERE scope='third'", 0)
	if _, ok, err := s.Admit(ctx, q, p); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestStorageHeldReaderAndWALRecovery(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	event := emit(t, s, "other", 1)
	s.now = func() time.Time { return at(1) }
	pending := accept(t, s)
	if result, err := s.Checkpoint(ctx, true); err != nil || result.Busy {
		t.Fatal(result, err)
	}
	ro, err := connect(path, "ro")
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	reader, err := ro.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	var original int
	if err = reader.QueryRowContext(ctx, "SELECT count(*) FROM operations").Scan(&original); err != nil {
		t.Fatal(err)
	}

	// Generate valid, bounded checkpoints until the pinned reader prevents
	// automatic recycling. The loop bound keeps regressions finite.
	for i := 0; i < 64; i++ {
		u, err := s.Storage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if u.AdmissionBlocked() {
			break
		}
		q, p := inputs()
		q.Scope = fmt.Sprintf("stress-%d", i)
		p.Resources = []string{q.Scope}
		q.Candidate = bytes.Repeat([]byte("x"), 64<<10)
		p.Target = bytes.Repeat([]byte("y"), 64<<10)
		if err = s.InitScope(ctx, q.Scope, p.Previous); err != nil {
			t.Fatal(err)
		}
		r, ok, err := s.Admit(ctx, q, p)
		if errors.Is(err, ErrStoragePressure) {
			break
		}
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		move(t, s, r.ID, op.Cancel, op.Evidence{}, 2, op.Compensated)
	}
	u, err := s.Storage(ctx)
	if err != nil || !u.AdmissionBlocked() || u.WALBytes < stopWALBytes {
		t.Fatal(u, err)
	}
	if _, err = s.Advance(ctx, pending.ID, op.Claim, op.Evidence{}); !errors.Is(err, ErrStoragePressure) {
		t.Fatal(err)
	}
	if got, created, err := s.Admit(ctx, pending.Request, pending.Plan); err != nil || created || got.ID != pending.ID || got.Claimed {
		t.Fatal(got.ID, created, err)
	}
	if err = s.Acknowledge(ctx, event); err != nil {
		t.Fatal(err)
	}
	if pass, err := s.MaintainWAL(ctx); err != nil || !pass.Deferred || pass.Truncated || !pass.After.AdmissionBlocked() {
		t.Fatal("maintenance must defer while pinned", pass, err)
	}
	if result, err := s.Checkpoint(ctx, false); err != nil || result.Frames <= result.Checkpointed {
		t.Fatal(result, err)
	}
	if result, err := s.Checkpoint(ctx, true); err != nil || !result.Busy {
		t.Fatal(result, err)
	}
	var held int
	if err = reader.QueryRowContext(ctx, "SELECT count(*) FROM operations").Scan(&held); err != nil || held != original {
		t.Fatal(held, original, err)
	}
	if err = reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	if pass, err := s.MaintainWAL(ctx); err != nil || pass.Deferred || !pass.Truncated || !pass.Before.AdmissionBlocked() || pass.After.AdmissionBlocked() {
		t.Fatal("maintenance did not restore admission", pass, err)
	}
	if result, err := s.Checkpoint(ctx, true); err != nil || result.Busy || result.Frames != 0 {
		t.Fatal(result, err)
	}
	u, err = s.Storage(ctx)
	if err != nil || u.AdmissionBlocked() || u.WALBytes != 0 {
		t.Fatal(u, err)
	}
	move(t, s, pending.ID, op.Claim, op.Evidence{}, 3, op.Applying)
	move(t, s, pending.ID, op.Resolve, fact(pending, 4, pending.Plan.Target), 5, op.Committed)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT count(*) FROM outbox", 1)
	count(t, s, "SELECT watermark FROM streams WHERE stream='ack.policy:other'", 1)
}

func TestMaintenancePreservesLowSpace(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "live.db"))
	emit(t, s, "home", 1)
	s.available = func(string) (int64, error) { return 0, nil }
	pass, err := s.MaintainWAL(ctx)
	if err != nil || !pass.Deferred || pass.Truncated || pass.After != pass.Before || !pass.After.AdmissionBlocked() {
		t.Fatal(pass, err)
	}
	s.available = availableBytes
	if pass, err := s.MaintainWAL(ctx); err != nil || pass.Deferred || pass.After.AdmissionBlocked() {
		t.Fatal(pass, err)
	}
	count(t, s, "SELECT count(*) FROM operations", 1)
	count(t, s, "SELECT count(*) FROM outbox", 1)
}
