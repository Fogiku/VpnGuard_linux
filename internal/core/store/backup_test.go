package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	op "vpnguard/internal/core/operation"
)

func TestSnapshotIncludesWALAndReservesPending(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "active.db")
	s := create(t, path)
	if _, err := s.db.Exec("PRAGMA wal_autocheckpoint=0"); err != nil {
		t.Fatal(err)
	}
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	if info, err := os.Stat(path + "-wal"); err != nil || info.Size() == 0 {
		t.Fatal("expected live WAL", err)
	}
	backup := filepath.Join(dir, "private ?.db")
	receipt, err := s.Backup(t.Context(), backup)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(backup); err != nil || info.Mode().Perm() != 0600 || receipt.Bytes != info.Size() || len(receipt.SHA256) != 64 {
		t.Fatal(receipt, err)
	}
	move(t, s, r.ID, op.Resolve, fact(r, 3, r.Plan.Target), 4, op.Committed)
	clone := filepath.Join(dir, "rehearsal.db")
	if err = RestoreCopy(t.Context(), backup, clone, receipt); err != nil {
		t.Fatal(err)
	}
	restored := reopen(t, clone)
	checkpoint, err := restored.Get(t.Context(), r.ID)
	if err != nil || checkpoint.Phase != op.Applying {
		t.Fatal(checkpoint, err)
	}
	count(t, restored, "SELECT count(*) FROM reservations", 2)
	count(t, restored, "SELECT count(*) FROM outbox", 0)
	move(t, restored, r.ID, op.Resolve, fact(r, 5, r.Plan.Previous), 6, op.Compensated)
	count(t, s, "SELECT count(*) FROM outbox", 1)
	count(t, s, "SELECT revision FROM applied", 1)
	count(t, restored, "SELECT count(*) FROM applied", 0)
}

func TestSnapshotNoOverwriteOrDamagedRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "live")
	s := create(t, path)
	backup := filepath.Join(dir, "backup")
	dst := filepath.Join(dir, "other")
	receipt, err := s.Backup(t.Context(), backup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Backup(t.Context(), backup); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err = RestoreCopy(t.Context(), backup, path, receipt); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = s.Backup(ctx, dst); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	wrong := receipt
	wrong.Bytes++
	if err = RestoreCopy(t.Context(), backup, dst, wrong); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if err = os.WriteFile(dst+"-wal", []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = RestoreCopy(t.Context(), backup, dst, receipt); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	file, err := os.OpenFile(backup, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.WriteAt([]byte("X"), 0); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if err = RestoreCopy(t.Context(), backup, dst, receipt); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if _, err = os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if tmp, err := filepath.Glob(filepath.Join(dir, ".core-snapshot-*")); err != nil || len(tmp) != 0 {
		t.Fatal(tmp, err)
	}
}

func TestInvalidSnapshotNotPublished(t *testing.T) {
	dir := t.TempDir()
	s := create(t, filepath.Join(dir, "active"))
	accept(t, s)
	if _, err := s.db.Exec("DELETE FROM reservations"); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "snapshot")
	if _, err := s.Backup(t.Context(), dst); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestCommittedSnapshot(t *testing.T) {
	dir := t.TempDir()
	s := create(t, filepath.Join(dir, "active"))
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	move(t, s, r.ID, op.Resolve, fact(r, 3, r.Plan.Target), 4, op.Committed)
	path := filepath.Join(dir, "sealed")
	receipt, err := s.Backup(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	clone := filepath.Join(dir, "restored")
	if err = RestoreCopy(t.Context(), path, clone, receipt); err != nil {
		t.Fatal(err)
	}
	restored := reopen(t, clone)
	count(t, restored, "SELECT count(*) FROM outbox", 1)
	count(t, restored, "SELECT revision FROM applied", 1)
	for i, sql := range []string{"UPDATE streams SET watermark=0", "DELETE FROM applied", "UPDATE checkpoints SET body=x'00'"} {
		clone = filepath.Join(dir, fmt.Sprintf("restore-%d", i))
		if err = RestoreCopy(t.Context(), path, clone, receipt); err != nil {
			t.Fatal(err)
		}
		s := reopen(t, clone)
		if _, err := s.db.Exec(sql); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Backup(t.Context(), filepath.Join(dir, "broken")); !errors.Is(err, ErrIntegrity) {
			t.Fatal(sql, err)
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}

	}
}
