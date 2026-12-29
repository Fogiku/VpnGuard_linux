package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/store"
	"vpnguard/internal/core/update"
)

// Restoring an old selection must not make a failed trial admissible again.
func TestUpdateAttemptFloor(t *testing.T) {
	u := updateFixture(t)
	old := u.install(t)
	ctx := t.Context()
	file := filepath.Join(u.Directory, "update.v1")
	original, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	slot, err := u.Apply(ctx, u.release(2), time.Minute, func(context.Context, update.Slot) error { return errors.New("unhealthy") })
	if !errors.Is(err, update.ErrRolledBack) || slot.Highest != 2 || slot.Manifest != old.Manifest {
		t.Fatal(slot, err)
	}
	u.AttemptFloor = slot.Highest
	raw, err := json.Marshal(u.Installer)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(updateDir(t), "policy")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	host, err := update.LoadInstaller(path)
	if err != nil || host.AttemptFloor != 2 {
		t.Fatal("floor not loaded", err)
	}
	if got, e := host.Recover(ctx); e != nil || got != slot {
		t.Fatal("legitimate rollback blocked", got, e)
	}
	if err = os.WriteFile(file, original, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = host.RecoverChecked(ctx, func(context.Context, update.Slot, []byte) error { t.Fatal("stale recovery admitted"); return nil })
	if !errors.Is(err, store.ErrDiverged) {
		t.Fatal("recovery", err)
	}
	for _, version := range []uint64{2, 3} {
		_, err = host.Apply(ctx, u.release(version), time.Minute, func(context.Context, update.Slot) error { t.Fatal("stale trial admitted"); return nil })
		if !errors.Is(err, store.ErrDiverged) {
			t.Fatal("apply", version, err)
		}
	}
	host.Directory = updateDir(t)
	if _, err = host.Restore(ctx, u.release(1), u.pin); !errors.Is(err, store.ErrDiverged) {
		t.Fatal("restore", err)
	}
	if entries, e := os.ReadDir(host.Directory); e != nil || len(entries) != 0 {
		t.Fatal("wrote stale installation", e)
	}
}

func TestUpdateIndependentAttempt(t *testing.T) {
	ctx := t.Context()
	u := updateFixture(t)
	u.AttemptDirectory = updateDir(t)
	u.AttemptFloor = 1
	if _, err := u.Restore(ctx, u.release(1), u.pin); !errors.Is(err, store.ErrDiverged) {
		t.Fatal("missing host mark", err)
	}
	if err := u.InitializeAttemptFloor(ctx); err != nil {
		t.Fatal(err)
	}
	old := u.install(t)
	journal := filepath.Join(u.Directory, "update.v1")
	external := filepath.Join(u.AttemptDirectory, "attempt.v1")
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	restore := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	initial, mark := read(journal), read(external)
	// A canceled supervisor loses the trial response. Reopen using the
	// original policy without updating its static floor from stdout.
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	_, err := u.Apply(work, u.release(2), time.Minute, func(c context.Context, slot update.Slot) error {
		if _, err := u.TrialCore(c, slot); err != nil {
			t.Fatal(err)
		}
		other := u.Installer
		other.Directory = updateDir(t)
		if _, err := other.Recover(ctx); !errors.Is(err, store.ErrBusy) {
			t.Fatal("parallel root", err)
		}
		cancel()
		return c.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	advanced, trial := read(external), read(journal)
	if string(advanced) == string(mark) {
		t.Fatal("host floor did not advance")
	}
	if err = u.InitializeAttemptFloor(ctx); !errors.Is(err, store.ErrDiverged) {
		t.Fatal("reinitialized", err)
	}
	blocked := func() {
		t.Helper()
		if _, err := u.RecoverChecked(ctx, func(context.Context, update.Slot, []byte) error { t.Fatal("started inconsistent slot"); return nil }); !errors.Is(err, store.ErrDiverged) {
			t.Fatal(err)
		}
		if _, err := u.Apply(ctx, u.release(3), time.Minute, func(context.Context, update.Slot) error { t.Fatal("started trial"); return nil }); !errors.Is(err, store.ErrDiverged) {
			t.Fatal(err)
		}
	}
	restore(journal, initial) // crash after the external rename, before trial publication
	blocked()
	restore(journal, trial)
	restore(external, mark)
	blocked()
	restore(external, advanced)
	slot, err := u.Recover(ctx)
	if err != nil || slot.Manifest != old.Manifest || slot.Highest != 2 {
		t.Fatal(slot, err)
	}
	if _, err = u.Apply(ctx, u.release(2), time.Minute, func(context.Context, update.Slot) error { t.Fatal("duplicate"); return nil }); !errors.Is(err, update.ErrRelease) {
		t.Fatal(err)
	}
	if _, err = u.Apply(ctx, u.release(3), time.Minute, func(context.Context, update.Slot) error { return nil }); err != nil {
		t.Fatal(err)
	}
	restore(journal, trial)
	blocked()
}

func TestUpdateAttemptDirectory(t *testing.T) {
	u := updateFixture(t)
	u.AttemptFloor = 1
	parent := updateDir(t)
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(filepath.Dir(u.Directory), alias); err != nil {
		t.Fatal(err)
	}
	u.AttemptDirectory = filepath.Join(alias, filepath.Base(u.Directory))
	if err := u.InitializeAttemptFloor(t.Context()); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("alias", err)
	}
	for _, dir := range []string{u.Directory, u.Backups.Archive, u.Backups.Catalog, u.Backups.Receiver.Directory, filepath.Join(u.Directory, "attempts"), "relative"} {
		u.AttemptDirectory = dir
		if err := u.InitializeAttemptFloor(t.Context()); !errors.Is(err, store.ErrIntegrity) {
			t.Fatal(dir, err)
		}
	}
	u.AttemptDirectory = updateDir(t)
	if err := u.InitializeAttemptFloor(t.Context()); err != nil {
		t.Fatal(err)
	}
	u.Backups.Receiver.Installation = "another"
	u.pin.Installation = "another"
	if _, err := u.Restore(t.Context(), u.release(1), u.pin); !errors.Is(err, store.ErrDiverged) {
		t.Fatal(err)
	}
}
