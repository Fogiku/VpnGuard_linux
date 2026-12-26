package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/store"
	"vpnguard/internal/core/update"
)

func TestTrialIsolatedCopy(t *testing.T) {
	u := updateFixture(t)
	old := u.install(t)
	var copyPath string
	got, err := u.Apply(t.Context(), u.release(2), time.Minute, func(ctx context.Context, staged update.Slot) error {
		unexpected := func(_, _ string) error { t.Fatal("wrong slot admitted"); return nil }
		if !errors.Is(u.RehearseTrial(ctx, old, unexpected), update.ErrRecovery) ||
			!errors.Is(u.RehearseTrial(t.Context(), staged, unexpected), update.ErrRecovery) {
			t.Fatal("missing deadline or stale slot")
		}
		return u.RehearseTrial(ctx, staged, func(path, expected string) error {
			copyPath = path
			if filepath.Dir(path) == staged.Directory || expected == "" {
				t.Fatal("unsafe copy")
			}
			return os.WriteFile(path, []byte("damaged"), 0600)
		})
	})
	if !errors.Is(err, update.ErrRolledBack) || !errors.Is(err, store.ErrIntegrity) || got.Manifest != old.Manifest || copyPath == "" {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(copyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("copy retained")
	}
}

func TestInterruptedUpdateRepair(t *testing.T) {
	for _, fault := range []string{"missing", "corrupt", "archive", "sidecar", "link", "idle"} {
		t.Run(fault, func(t *testing.T) {
			u := updateFixture(t)
			original := u.install(t)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			fallback := filepath.Join(original.Directory, "core.db")
			if fault != "idle" {
				var staged string
				_, err := u.Apply(ctx, u.release(2), time.Minute, func(_ context.Context, s update.Slot) error {
					staged = s.Directory
					stop()
					return ctx.Err()
				})
				if !errors.Is(err, update.ErrRecovery) || staged == "" {
					t.Fatal(err)
				}
				files, err := filepath.Glob(filepath.Join(u.Directory, "slot-*", "core.db"))
				if err != nil || len(files) != 3 {
					t.Fatal(files, err)
				}
				for _, file := range files {
					if filepath.Dir(file) != original.Directory && filepath.Dir(file) != staged {
						fallback = file
					}
				}
			}
			write := func(path string) {
				if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch fault {
			case "link", "missing":
				if err := os.Remove(fallback); err != nil {
					t.Fatal(err)
				}
				if fault == "link" {
					if err := os.Symlink(filepath.Join(original.Directory, "core.db"), fallback); err != nil {
						t.Fatal(err)
					}
				}
			case "archive":
				write(fallback)
				files, err := filepath.Glob(filepath.Join(u.Backups.Archive, "core-backup-*.db"))
				if err != nil || len(files) < 2 {
					t.Fatal(err, files)
				}
				write(files[len(files)-1])
			case "sidecar":
				write(fallback + "-wal")
			default:
				write(fallback)
			}
			want := fault == "missing" || fault == "corrupt"
			calls := 0
			got, err := u.RecoverChecked(t.Context(), func(_ context.Context, slot update.Slot, _ []byte) error {
				calls++
				if want && (slot.Manifest != original.Manifest || slot.Directory == filepath.Dir(fallback) || slot.Highest != 2) {
					t.Fatal(slot)
				}
				return nil
			})
			if !want {
				if err == nil || got.Directory != "" {
					t.Fatal("unsafe recovery", got, err)
				}
				return
			}
			if err != nil || calls != 1 {
				t.Fatal(err, calls)
			}
			if again, err := u.Recover(t.Context()); err != nil || again != got {
				t.Fatal(again, got, err)
			}
		})
	}
}
