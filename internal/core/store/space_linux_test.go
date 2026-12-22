package store

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	op "vpnguard/internal/core/operation"
)

func TestFilesystemPressure(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	s := create(t, path)
	u, err := s.Storage(ctx)
	if err != nil || u.AvailableBytes <= 0 || u.ReserveBytes < minFreeBytes {
		t.Fatal(u, err)
	}
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	// Model a concurrent writer consuming available blocks. Do not fill the
	// host's actual filesystem. Exercise the real SQLite transaction path.
	free := u.ReserveBytes
	s.available = func(string) (int64, error) { return free, nil }
	if err := s.InitScope(ctx, "third", []byte("old")); !errors.Is(err, ErrStoragePressure) {
		t.Fatal(err)
	}
	if got, created, err := s.Admit(ctx, r.Request, r.Plan); err != nil || created || got.ID != r.ID {
		t.Fatal(got, created, err)
	}
	move(t, s, r.ID, op.Resolve, fact(r, 3, r.Plan.Target), 4, op.Committed)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT count(*) FROM outbox", 1)
	dst := filepath.Join(dir, "snapshot")
	free++
	if _, err := s.Backup(ctx, dst); !errors.Is(err, ErrStoragePressure) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := checkCopySpace(s.available, dst, math.MaxInt64); !errors.Is(err, ErrStoragePressure) {
		t.Fatal(err)
	}
	s.available = func(string) (int64, error) { return 0, os.ErrPermission }
	if err := s.InitScope(ctx, "third", []byte("old")); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	s.available = availableBytes
	if err := s.InitScope(ctx, "third", []byte("old")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup(ctx, dst); err != nil {
		t.Fatal(err)
	}
}

func TestFilesystemPressureAtCommit(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "db"))
	n := 0
	s.available = func(string) (int64, error) {
		n++
		if n == 1 {
			return minFreeBytes + 1, nil
		}
		return 0, nil
	}
	q, p := inputs()
	if _, ok, err := s.Admit(t.Context(), q, p); ok || !errors.Is(err, ErrStoragePressure) {
		t.Fatal(ok, err)
	}
	count(t, s, "SELECT count(*) FROM operations", 0)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT count(*) FROM audit", 0)
}
