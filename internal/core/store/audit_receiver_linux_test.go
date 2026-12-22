package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	op "vpnguard/internal/core/operation"
)

func testReceiver(t *testing.T) AuditReceiver {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	return AuditReceiver{Directory: d, Installation: "gateway-1"}
}

func TestAuditReceiverRestartAndRollback(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path, backup := filepath.Join(dir, "current.db"), filepath.Join(dir, "before.db")
	s := create(t, path)
	a := testReceiver(t)
	if _, err := a.Enroll(ctx, s); !errors.Is(err, ErrIntegrity) {
		t.Fatal("empty journal", err)
	}
	emit(t, s, "home", 1)
	first, err := a.Enroll(ctx, s)
	if err != nil || first.Sequence != 3 {
		t.Fatal(first, err)
	}
	if _, err := a.Enroll(ctx, s); !errors.Is(err, op.ErrConflict) {
		t.Fatal("second enrollment", err)
	}
	if _, err := a.Publish(ctx, s, AuditGenesis()); !errors.Is(err, ErrIntegrity) {
		t.Fatal("implicit enrollment", err)
	}
	if got, err := a.Publish(ctx, s, first); err != nil || got != first {
		t.Fatal(got, err)
	}
	if _, err := s.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	emit(t, s, "home", 2)
	// Discard the response, reconstruct the receiver, then retry with a
	// stale predecessor. The persisted winner must not be overwritten.
	if _, err := a.Publish(ctx, s, first); err != nil {
		t.Fatal(err)
	}
	restart := AuditReceiver{Directory: a.Directory, Installation: a.Installation}
	head, err := restart.Load(ctx)
	if err != nil || head.Sequence != 6 {
		t.Fatal(head, err)
	}
	if _, err := restart.Publish(ctx, s, first); !errors.Is(err, op.ErrConflict) {
		t.Fatal("stale publisher", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if stale, err := restart.Open(ctx, backup); stale != nil || !errors.Is(err, ErrIntegrity) {
		t.Fatal("accepted old backup", err)
	}
	old, err := Open(ctx, backup)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	emit(t, old, "other", 1)
	if _, err := restart.Publish(ctx, old, head); !errors.Is(err, ErrIntegrity) {
		t.Fatal("accepted divergent prefix at same length", err)
	}
	if got, err := restart.Load(ctx); err != nil || got != head {
		t.Fatal(got, err)
	}
	fresh, err := restart.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
}

func TestAuditReceiverConcurrentFork(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "one.db"))
	a := testReceiver(t)
	emit(t, s, "home", 1)
	prev, err := a.Enroll(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "other.db")
	if _, err = s.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	other, err := a.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	emit(t, s, "home", 2)
	emit(t, other, "other", 1)
	var wg sync.WaitGroup
	results := make(chan AuditCheckpoint, 2)
	for _, db := range []*Store{s, other} {
		wg.Go(func() {
			got, err := a.Publish(ctx, db, prev)
			if err == nil {
				results <- got
			} else if !errors.Is(err, ErrBusy) && !errors.Is(err, op.ErrConflict) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	close(results)
	if len(results) != 1 {
		t.Fatalf("%d successful publications", len(results))
	}
	if head, err := a.Load(ctx); err != nil || head != <-results {
		t.Fatal(head, err)
	}
}

func TestAuditReceiverFailsClosed(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	emit(t, s, "home", 1)
	bad := AuditReceiver{Directory: filepath.Dir(s.path), Installation: "same"}
	if err := os.Chmod(bad.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Enroll(ctx, s); !errors.Is(err, ErrIntegrity) {
		t.Fatal("database directory accepted", err)
	}
	for _, attack := range []string{"installation", "missing", "private", "hardlink", "symlink", "corrupt", "truncated", "directory"} {
		t.Run(attack, func(t *testing.T) {
			a := testReceiver(t)
			prev, err := a.Enroll(ctx, s)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(a.Directory, auditReceiptName)
			switch attack {
			case "installation":
				a.Installation = "another"
			case "missing":
				err = os.Remove(path)
			case "private":
				err = os.Chmod(path, 0644)
			case "directory":
				err = os.Chmod(a.Directory, 0755)
			case "hardlink":
				err = os.Link(path, path+".link")
			case "symlink":
				if err = os.Rename(path, path+".real"); err == nil {
					err = os.Symlink(path+".real", path)
				}
			case "corrupt":
				b, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				b[0] ^= 1
				err = os.WriteFile(path, b, 0600)
			case "truncated":
				err = os.Truncate(path, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.Load(ctx); err == nil {
				t.Fatal("damaged receipt accepted")
			}
			if _, err := a.Publish(ctx, s, prev); err == nil {
				t.Fatal("damaged receipt overwritten")
			}
			if db, err := a.Open(ctx, s.path); db != nil || err == nil {
				t.Fatal("opened without confirmation", err)
			}
		})
	}
}
