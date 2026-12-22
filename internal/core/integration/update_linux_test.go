package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/update"
)

func updateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

type updates struct {
	update.Installer
	pin update.Pin
	key ed25519.PrivateKey
}

func (u updates) release(n uint64) update.Bundle {
	b := update.Bundle{Core: []byte(fmt.Sprintf("synthetic core %d", n)), SBOM: []byte("components"), Provenance: []byte("test builder")}
	b.Manifest = update.Manifest{Version: n, Compatibility: u.Trust.Compatibility, Bytes: int64(len(b.Core)),
		Core: sha256.Sum256(b.Core), SBOM: sha256.Sum256(b.SBOM), Provenance: sha256.Sum256(b.Provenance)}
	b.Signature = ed25519.Sign(u.key, b.Manifest.SigningBytes())
	return b
}

func updateFixture(t *testing.T) updates {
	t.Helper()
	s, a, head := auditFixture(t)
	b := store.BackupSchedule{Archive: updateDir(t), Catalog: updateDir(t), Receiver: a, Interval: time.Hour,
		Retention: store.BackupRetention{Keep: 2, MinAge: 2 * time.Hour, Limit: 1}}
	run, err := b.Initialize(t.Context(), s, time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := update.Compatibility{Architecture: runtime.GOARCH, Schema: 2, Executor: 1, SDK: 1}
	u := updates{Installer: update.Installer{Directory: updateDir(t), Backups: b,
		Trust: update.Trust{Key: pub, Compatibility: c, Minimum: 1}}, key: key}
	u.pin = update.Pin{Installation: a.Installation, Highest: 1, ManifestHash: sha256.Sum256(u.release(1).Manifest.SigningBytes()),
		Head: head, Backup: run.Latest}
	return u
}

func (u updates) install(t *testing.T) update.Slot {
	t.Helper()
	slot, err := u.Restore(t.Context(), u.release(1), u.pin)
	if err != nil {
		t.Fatal(err)
	}
	return slot
}

func (u updates) db(t *testing.T, slot update.Slot) *store.Store {
	t.Helper()
	s, err := u.Backups.Receiver.Open(t.Context(), filepath.Join(slot.Directory, "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUpdateRestoreAndCommit(t *testing.T) {
	ctx := t.Context()
	u := updateFixture(t)
	before := u.install(t)
	if _, err := u.Restore(ctx, u.release(1), u.pin); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	// Advance the dispatcher without changing the audit chain. A merely
	// recent scheduled backup would lose this acknowledgment.
	s := u.db(t, before)
	batch, err := s.PolicyBatch(ctx, "audit-0", 1)
	if err != nil || len(batch.Events) != 1 {
		t.Fatal(batch, err)
	}
	if err = errors.Join(s.Acknowledge(ctx, batch.Events[0]), s.Close()); err != nil {
		t.Fatal(err)
	}
	calls := 0
	next, err := u.Apply(ctx, u.release(2), time.Minute, func(trial context.Context, slot update.Slot) error {
		calls++
		if _, err := u.Recover(trial); !errors.Is(err, store.ErrBusy) {
			t.Fatal(err)
		}
		if slot.Manifest.Version != 2 || slot.Directory == before.Directory {
			t.Fatal(slot)
		}
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatal(calls, err)
	}
	if got, err := u.Recover(ctx); err != nil || got != next {
		t.Fatal(got, err)
	}
	s = u.db(t, next)
	batch, err = s.PolicyBatch(ctx, "audit-0", 1)
	if err != nil || batch.Cursor != 1 || len(batch.Events) != 0 {
		t.Fatal(batch, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint64{1, 2} {
		if _, err := u.Apply(ctx, u.release(v), time.Minute, func(context.Context, update.Slot) error {
			t.Fatal("replayed probe")
			return nil
		}); !errors.Is(err, update.ErrRelease) {
			t.Fatal(err)
		}
	}
}

func TestUpdateRollback(t *testing.T) {
	for _, failure := range []string{"no start", "deadline", "image", "database", "sidecar", "interruption"} {
		t.Run(failure, func(t *testing.T) {
			u := updateFixture(t)
			before := u.install(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			timeout := time.Minute
			if failure == "deadline" {
				timeout = 250 * time.Millisecond
			}
			var trial update.Slot
			after, err := u.Apply(ctx, u.release(2), timeout, func(probe context.Context, slot update.Slot) error {
				trial = slot
				switch failure {
				case "no start":
					return errors.New("stopped")
				case "deadline":
					<-probe.Done()
					return nil
				case "image":
					return os.WriteFile(filepath.Join(slot.Directory, "core"), []byte("changed"), 0600)
				case "database":
					// A valid SQLite writer can change the image even without
					// publishing to the receiver.
					s := u.db(t, slot)
					auditBatch(t, s, 1)
					return s.Close()
				case "sidecar":
					return os.WriteFile(filepath.Join(slot.Directory, "core.db-wal"), nil, 0600)
				case "interruption":
					cancel()
					return context.Canceled
				}
				return nil
			})
			if failure == "interruption" {
				if !errors.Is(err, update.ErrRecovery) || after.Directory != "" {
					t.Fatal(after, err)
				}
				if _, err = u.Apply(t.Context(), u.release(3), time.Minute, func(context.Context, update.Slot) error {
					t.Fatal("second trial before recovery")
					return nil
				}); !errors.Is(err, update.ErrRecovery) {
					t.Fatal(err)
				}
				after, err = u.Recover(t.Context())
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, update.ErrRolledBack) {
				t.Fatal(err)
			}
			if trial.Directory == "" || after.Directory == trial.Directory || after.Directory == before.Directory ||
				after.Manifest != before.Manifest || after.Highest != 2 {
				t.Fatal(before, trial, after)
			}
			if again, err := u.Recover(t.Context()); err != nil || again != after {
				t.Fatal(again, err)
			}
			if _, err := u.Apply(t.Context(), u.release(2), time.Minute, func(context.Context, update.Slot) error {
				t.Fatal("replayed failed release")
				return nil
			}); !errors.Is(err, update.ErrRelease) {
				t.Fatal(err)
			}
		})
	}
}

func TestUpdateRestorePins(t *testing.T) {
	ctx := t.Context()
	u := updateFixture(t)
	for _, mutate := range []func(*update.Pin){
		func(p *update.Pin) { p.Installation = "elsewhere" },
		func(p *update.Pin) { p.ManifestHash[0]++ },
		func(p *update.Pin) { p.Head.Sequence++ },
		func(p *update.Pin) { p.Backup.Receipt.Bytes++ },
		func(p *update.Pin) { p.Highest = 0 },
	} {
		pin := u.pin
		mutate(&pin)
		if got, err := u.Restore(ctx, u.release(1), pin); err == nil || got.Directory != "" {
			t.Fatal(got, err)
		}
	}
	// A later backup at the same audit head cannot silently replace a
	// separately authorized recovery point, even on a clean host.
	original := u.install(t)
	s := u.db(t, original)
	batch, err := s.PolicyBatch(ctx, "audit-0", 1)
	if err != nil || len(batch.Events) != 1 {
		t.Fatal(batch, err)
	}
	if err = s.Acknowledge(ctx, batch.Events[0]); err != nil {
		t.Fatal(err)
	}
	if _, err = u.Backups.Snapshot(ctx, s, time.Now()); err != nil {
		t.Fatal(err)
	}
	u.Directory = updateDir(t)
	if _, err = u.Restore(ctx, u.release(1), u.pin); !errors.Is(err, store.ErrDiverged) {
		t.Fatal(err)
	}
	auditBatch(t, s, 1)
	if _, err = u.Backups.Receiver.Publish(ctx, s, u.pin.Head); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	u.Directory = updateDir(t)
	if _, err = u.Restore(ctx, u.release(1), u.pin); !errors.Is(err, store.ErrDiverged) {
		t.Fatal(err)
	}
}

func TestUpdateRefusesUnsafeSource(t *testing.T) {
	for _, problem := range []string{"pending", "unpublished", "rollback receiver", "archive", "journal", "signature", "symlink", "missing"} {
		t.Run(problem, func(t *testing.T) {
			ctx := t.Context()
			u := updateFixture(t)
			before := u.install(t)
			next := u.release(2)
			var err error
			switch problem {
			case "pending":
				s := u.db(t, before)
				q := op.Request{Key: op.Key{Scope: "pending", Actor: "actor", Token: "token"}, Candidate: []byte("new"), Deadline: time.Now().Add(time.Minute)}
				p := op.Plan{Generation: 1, Epoch: 1, Resources: []string{"pending"}, Previous: []byte("old"), Target: q.Candidate}
				if err = s.InitScope(ctx, "pending", p.Previous); err != nil {
					t.Fatal(err)
				}
				if _, _, err = s.Admit(ctx, q, p); err != nil {
					t.Fatal(err)
				}
				if _, err = u.Backups.Receiver.Publish(ctx, s, u.pin.Head); err != nil {
					t.Fatal(err)
				}
				err = s.Close()
			case "unpublished":
				s := u.db(t, before)
				auditBatch(t, s, 1)
				err = s.Close()
			case "rollback receiver":
				receipt := filepath.Join(u.Backups.Receiver.Directory, "confirmed.v1")
				old, err := os.ReadFile(receipt)
				if err != nil {
					t.Fatal(err)
				}
				s := u.db(t, before)
				auditBatch(t, s, 1)
				if _, err = u.Backups.Receiver.Publish(ctx, s, u.pin.Head); err != nil {
					t.Fatal(err)
				}
				if err = s.Close(); err != nil {
					t.Fatal(err)
				}
				// Advance the installer's own floor, then roll back both
				// other copies of the audit chain.
				after, err := u.Apply(ctx, next, time.Minute, func(context.Context, update.Slot) error { return nil })
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(u.pin.Backup.Path(u.Backups.Archive))
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(receipt, old, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(after.Directory, "core.db"), data, 0600); err != nil {
					t.Fatal(err)
				}
				if _, err = u.Recover(ctx); err == nil {
					t.Fatal("accepted a joint rollback of receiver and SQLite")
				}
				next = u.release(3)
			case "archive":
				err = os.WriteFile(u.pin.Backup.Path(u.Backups.Archive), []byte("changed"), 0600)
			case "journal":
				err = os.WriteFile(filepath.Join(u.Directory, "update.v1"), []byte("changed"), 0600)
			case "signature":
				next.Signature[0]++
			case "symlink":
				core := filepath.Join(before.Directory, "core")
				if err = os.Rename(core, core+".old"); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(core+".old", core)
			case "missing":
				err = os.Rename(filepath.Join(u.Directory, "update.v1"), filepath.Join(u.Directory, "lost"))
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := u.Apply(ctx, next, time.Minute, func(context.Context, update.Slot) error {
				t.Fatal("unsafe trial")
				return nil
			})
			if err == nil || got.Directory != "" || problem == "pending" && !errors.Is(err, store.ErrUnresolved) {
				t.Fatal(got, err)
			}
		})
	}
}
