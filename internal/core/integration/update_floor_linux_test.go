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
