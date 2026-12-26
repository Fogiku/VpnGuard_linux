package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"vpnguard/internal/core/store"
)

// RehearseTrial is called by the independent supervisor inside Apply's
// exclusive trial. The child sees only the path to a disposable database.
// Its one-line proof must match the host's independently sealed snapshot,
// including metadata that can advance without an audit entry (e.g. cursors).
func (i Installer) RehearseTrial(ctx context.Context, slot Slot, run func(path, expected string) error) (err error) {
	if run == nil {
		return ErrRecovery
	}
	d, err := private(i.Directory, true)
	if err != nil {
		return err
	}
	defer d.Close()
	r, err := i.load(d)
	if err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if r.Trial == nil || !ok || deadline.After(r.Trial.Deadline) || i.slot(r.Trial.Candidate, r.Highest) != slot {
		return ErrRecovery
	}
	work, err := os.MkdirTemp(i.Directory, ".copy-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(work)) }()
	src, dst := filepath.Join(slot.Directory, "core.db"), filepath.Join(work, "copy.db")
	want := r.Backup.Receipt
	if err := store.RestoreCopy(ctx, src, dst, want); err != nil {
		return err
	}
	if err := i.confirmed(ctx, r.Head); err != nil {
		return err
	}
	expected := fmt.Sprintf("vpnguard.core-copy.v1 %d %d %s %d %s\n", slot.Manifest.Compatibility.Schema,
		want.Bytes, want.SHA256, r.Head.Sequence, r.Head.Digest)
	if err := run(dst, expected); err != nil {
		return err
	}
	return errors.Join(checkFrozen(dst, want), ctx.Err())
}

// An interrupted trial has never admitted a writer. Only in this state
// may we repair a missing or damaged fallback from the exact pinned archive.
// An active store could have advanced (even without new audit entries).
// A sidecar may indicate an unexpected writer. Preserve that evidence.
func (i Installer) ensureFallback(ctx context.Context, r *record, previous Bundle) error {
	path := filepath.Join(i.Directory, r.Active.Name, "core.db")
	if err := checkFrozen(path, r.Backup.Receipt); err == nil {
		return i.confirmed(ctx, r.Head)
	} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, store.ErrIntegrity) {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return store.ErrIntegrity
		}
	}
	f, err := private(path, false)
	if err == nil {
		if err := f.Close(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := i.checkBackup(ctx, *r); err != nil {
		return err
	}
	repaired, err := i.stage(ctx, previous, *r)
	if err != nil {
		return err
	}
	r.Active = repaired
	return nil
}
