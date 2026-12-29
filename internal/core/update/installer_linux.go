package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"vpnguard/internal/core/store"
)

// Installer requires a private, independently rollback-protected directory
// under a trusted parent. Keep it separate from the backup domains. Stop all
// writers and scheduled jobs for the duration of each call. The host owns
// key provisioning, external checkpoint publication and slot retirement.
type Installer struct {
	Directory string
	Backups   store.BackupSchedule
	Trust     Trust
	// AttemptFloor is the highest attempted version independently recorded
	// by the host. Unlike Trust.Minimum it must not exclude a valid fallback.
	AttemptFloor uint64 `json:",omitempty"`
	// Optional independent, pre-provisioned 0700 host directory per installation.
	AttemptDirectory string `json:",omitempty"`
}

// Pin is supplied independently of the restored files, including the highest
// attempted release even if the last update rolled back.
type Pin struct {
	Installation string
	Highest      uint64
	ManifestHash [32]byte // SHA-256 of SigningBytes
	Head         store.AuditCheckpoint
	Backup       store.BackupPoint
}

type Slot struct {
	Directory string // core, sbom, provenance and core.db
	Manifest  Manifest
	Highest   uint64
}

// Probe is a trusted, synchronous, read-only host check. Observe the deadline,
// stop any trial workers before returning and keep admissions closed. The host
// must separately supervise hangs and invoke Recover after a crash.
type Probe func(context.Context, Slot) error

var (
	ErrRecovery   = errors.New("unfinished Core update requires recovery")
	ErrRolledBack = errors.New("previous Core restored")
)

func (i Installer) slot(img image, highest uint64) Slot {
	return Slot{filepath.Join(i.Directory, img.Name), img.Manifest, highest}
}

// Restore creates the first selection in an empty installation. Never use a
// missing journal to infer permission to initialize an existing installation.
func (i Installer) Restore(ctx context.Context, b Bundle, pin Pin) (Slot, error) {
	if err := i.Trust.Verify(b); err != nil {
		return Slot{}, err
	}
	if pin.Installation != i.Backups.Receiver.Installation || pin.Highest < b.Manifest.Version || pin.Highest < i.AttemptFloor ||
		pin.ManifestHash != sha256.Sum256(b.Manifest.SigningBytes()) {
		return Slot{}, store.ErrDiverged
	}
	d, floor, err := i.lock(ctx)
	if err != nil {
		return Slot{}, err
	}
	defer d.Close()
	if floor != nil {
		defer floor.Close()
	}
	if err = i.checkAttempt(pin.Highest); err != nil {
		return Slot{}, err
	}
	files, err := d.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return Slot{}, err
	}
	if len(files) != 0 {
		return Slot{}, os.ErrExist
	}
	r := record{Installation: pin.Installation, Highest: pin.Highest, Head: pin.Head, Backup: pin.Backup}
	if err := i.checkBackup(ctx, r); err != nil {
		return Slot{}, err
	}
	r.Active, err = i.stage(ctx, b, r)
	if err != nil {
		return Slot{}, err
	}
	return i.selectSlot(ctx, d, r)
}

// Apply seals a fresh snapshot even if a scheduled backup just ran. Both
// slots must fit and validate before the durable trial starts. If a probe
// fails, ErrRolledBack with a nonempty Slot confirms successful rollback.
// For an ambiguous I/O error or interruption use Recover before startup.
func (i Installer) Apply(ctx context.Context, b Bundle, timeout time.Duration, probe Probe) (Slot, error) {
	if probe == nil || timeout <= 0 {
		return Slot{}, store.ErrIntegrity
	}
	if err := i.Trust.Verify(b); err != nil {
		return Slot{}, err
	}
	d, floor, err := i.lock(ctx)
	if err != nil {
		return Slot{}, err
	}
	defer d.Close()
	if floor != nil {
		defer floor.Close()
	}
	r, err := i.load(d)
	if err != nil {
		return Slot{}, err
	}
	if r.Trial != nil {
		return Slot{}, ErrRecovery
	}
	if b.Manifest.Version <= r.Highest {
		return Slot{}, ErrRelease
	}
	prev, err := i.readImage(r.Active)
	if err != nil {
		return Slot{}, err
	}
	if err := i.snapshot(ctx, &r); err != nil {
		return Slot{}, err
	}
	r.Active, err = i.stage(ctx, prev, r)
	if err != nil {
		return Slot{}, err
	}
	next, err := i.stage(ctx, b, r)
	if err != nil {
		return Slot{}, err
	}
	r.Highest = next.Manifest.Version
	deadline := time.Now().Add(timeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	trial, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	r.Trial = &attempt{Candidate: next, Deadline: deadline.UTC()}
	if err = i.publishAttempt(trial, floor, r.Highest); err != nil {
		return Slot{}, err
	}
	if err := r.save(trial, d); err != nil {
		return Slot{}, err
	}
	if err = trial.Err(); err == nil {
		err = probe(trial, i.slot(next, r.Highest))
	}
	if err == nil {
		committed := r
		committed.Active = next
		err = i.checkSlot(trial, committed)
		if err == nil {
			return i.commit(trial, d, committed)
		}
	}
	// A canceled parent leaves the durable trial for an independent Recover.
	slot, rollbackErr := i.selectSlot(ctx, d, r)
	if rollbackErr != nil {
		return Slot{}, errors.Join(ErrRecovery, err, rollbackErr)
	}
	return slot, errors.Join(ErrRolledBack, err)
}

// Recover never runs a candidate. Repeated recovery returns the same
// selection. A failed integrity check leaves the installer closed.
func (i Installer) Recover(ctx context.Context) (Slot, error) {
	return i.recover(ctx, nil)
}

// RecoverChecked keeps the exclusive lock while the host proves the selected
// image can boot. Never run the interrupted candidate, even if a probe took
// place just before the crash. Failure leaves the recovery marker intact.
func (i Installer) RecoverChecked(ctx context.Context, check func(context.Context, Slot, []byte) error) (Slot, error) {
	if check == nil {
		return Slot{}, store.ErrIntegrity
	}
	return i.recover(ctx, check)
}

func (i Installer) recover(ctx context.Context, check func(context.Context, Slot, []byte) error) (Slot, error) {
	d, floor, err := i.lock(ctx)
	if err != nil {
		return Slot{}, err
	}
	defer d.Close()
	if floor != nil {
		defer floor.Close()
	}
	r, err := i.load(d)
	if err != nil {
		return Slot{}, err
	}
	if r.Trial != nil && check == nil {
		return i.selectSlot(ctx, d, r)
	}
	if check != nil {
		b, err := i.readImage(r.Active)
		if err != nil {
			return Slot{}, err
		}
		if r.Trial != nil {
			if err = i.ensureFallback(ctx, &r, b); err != nil {
				return Slot{}, err
			}
		}
		if err = check(ctx, i.slot(r.Active, r.Highest), b.Core); err != nil {
			return Slot{}, err
		}
		if r.Trial != nil {
			return i.selectSlot(ctx, d, r)
		}
	}
	if _, err = i.readImage(r.Active); err != nil {
		return Slot{}, err
	}
	s, _, err := i.open(ctx, r)
	if err != nil {
		return Slot{}, err
	}
	if err = s.Close(); err != nil {
		return Slot{}, err
	}
	return i.slot(r.Active, r.Highest), nil
}

// Require an independently confirmed head. A stale receiver must catch up
// before admission. A receiver ahead of the restored data must never be reset.
func (i Installer) open(ctx context.Context, r record) (*store.Store, store.AuditCheckpoint, error) {
	s, err := i.Backups.Receiver.Open(ctx, filepath.Join(i.Directory, r.Active.Name, "core.db"))
	if err != nil {
		return nil, store.AuditCheckpoint{}, err
	}
	head, err := s.NextAuditCheckpoint(ctx, r.Head)
	if err == nil {
		err = i.confirmed(ctx, head)
	}
	if err != nil {
		return nil, store.AuditCheckpoint{}, errors.Join(err, s.Close())
	}
	return s, head, nil
}

func (i Installer) confirmed(ctx context.Context, head store.AuditCheckpoint) error {
	got, err := i.Backups.Receiver.Load(ctx)
	if err != nil {
		return err
	}
	if got != head {
		return store.ErrDiverged
	}
	return nil
}

func (i Installer) snapshot(ctx context.Context, r *record) (err error) {
	s, head, err := i.open(ctx, *r)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if pending, err := s.Pending(ctx, ""); err != nil {
		return err
	} else if len(pending) != 0 {
		return store.ErrUnresolved
	}
	run, err := i.Backups.Snapshot(ctx, s, time.Now())
	if err != nil {
		return err
	}
	r.Head, r.Backup = head, run.Latest
	return i.checkBackup(ctx, *r)
}

func (i Installer) checkBackup(ctx context.Context, r record) error {
	if err := i.confirmed(ctx, r.Head); err != nil {
		return err
	}
	report, err := store.RehearseBackup(ctx, i.Backups.Archive, r.Backup, r.Head)
	if err != nil {
		return err
	}
	if report.Head != r.Head || report.Schema != i.Trust.Compatibility.Schema {
		return store.ErrDiverged
	}
	if report.Pending != 0 {
		return store.ErrUnresolved
	}
	return nil
}

func (i Installer) stage(ctx context.Context, b Bundle, r record) (image, error) {
	path, err := os.MkdirTemp(i.Directory, "slot-")
	if err != nil {
		return image{}, err
	}
	for name, data := range map[string][]byte{"core": b.Core, "sbom": b.SBOM, "provenance": b.Provenance} {
		f, err := os.OpenFile(filepath.Join(path, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return image{}, err
		}
		if err = write(f, data); err != nil {
			return image{}, err
		}
	}
	// RestoreLatest synchronizes the slot directory before returning.
	s, point, err := i.Backups.RestoreLatest(ctx, filepath.Join(path, "core.db"))
	if err != nil {
		return image{}, err
	}
	if err = s.Close(); err != nil {
		return image{}, err
	}
	if point.Receipt != r.Backup.Receipt || !point.SavedAt.Equal(r.Backup.SavedAt) {
		return image{}, store.ErrDiverged
	}
	r.Active = image{filepath.Base(path), b.Manifest, b.Signature}
	return r.Active, i.checkSlot(ctx, r)
}

func (i Installer) checkSlot(ctx context.Context, r record) error {
	if _, err := i.readImage(r.Active); err != nil {
		return err
	}
	if err := checkFrozen(filepath.Join(i.Directory, r.Active.Name, "core.db"), r.Backup.Receipt); err != nil {
		return err
	}
	return i.confirmed(ctx, r.Head)
}

func (i Installer) selectSlot(ctx context.Context, d *os.File, r record) (Slot, error) {
	if err := i.checkSlot(ctx, r); err != nil {
		return Slot{}, err
	}
	return i.commit(ctx, d, r)
}

func (i Installer) commit(ctx context.Context, d *os.File, r record) (Slot, error) {
	r.Trial = nil
	if err := r.save(ctx, d); err != nil {
		return Slot{}, err
	}
	return i.slot(r.Active, r.Highest), nil
}
