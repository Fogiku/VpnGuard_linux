package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Slots are private rehearsal files. A caller must first create original.db
// and use RestoreCopy with a trusted receipt to prepare restored.db. Neither
// file is renamed or overwritten. All writers must honor the directory lock.
type Slot string

const (
	Original Slot = "original.db"
	Restored Slot = "restored.db"
)

var (
	ErrBusy     = errors.New("core directory already owned")
	ErrDiverged = errors.New("core copies differ")
)

func lockDirectory(dir string) (*os.File, error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err == nil && (!info.IsDir() || info.Mode().Perm()&0077 != 0) {
		err = ErrIntegrity
	}
	if err == nil {
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		d.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return d, nil
}

func selected(dir string) (Slot, error) {
	path := filepath.Join(dir, "active")
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 32 {
		return "", ErrIntegrity
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	slot := Slot(b)
	if slot != Original && slot != Restored {
		return "", ErrIntegrity
	}
	return slot, nil
}

// WithActive owns the store for the entire lifetime of run. Missing or
// malformed selection is an error, never a fallback to an older generation.
func WithActive(ctx context.Context, dir string, run func(*Store) error) (err error) {
	d, err := lockDirectory(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	slot, err := selected(dir)
	if err != nil {
		return err
	}
	db, err := Open(ctx, filepath.Join(dir, string(slot)))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return run(db)
}

// Select switches offline only. Pass ("", Original) once for initialization.
// Returning to the original is allowed only until the first divergent write.
// On ambiguous I/O failure reopen the selection before taking further action.
func Select(ctx context.Context, dir string, from, to Slot) error {
	return selectSlot(ctx, dir, from, to, os.Rename)
}

func selectSlot(ctx context.Context, dir string, from, to Slot, rename func(string, string) error) error {
	d, err := lockDirectory(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	current, err := selected(dir)
	if err != nil && !(from == "" && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if current != from || from == to || (to != Original && to != Restored) || (from == "" && to != Original) {
		return ErrDiverged
	}
	path := filepath.Join(dir, string(to))
	candidate, err := Open(ctx, path)
	if err != nil {
		return err
	}
	if err = errors.Join(validateCopy(ctx, candidate.db), candidate.Close()); err != nil {
		return err
	}
	if from != "" {
		prior, err := Open(ctx, filepath.Join(dir, string(from)))
		if err != nil {
			return err
		}
		if err = errors.Join(compareSlots(ctx, prior.db, path), prior.Close()); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".selection-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(string(to))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = rename(f.Name(), filepath.Join(dir, "active")); err != nil {
		return err
	}
	return d.Sync()
}

// Both schemas have already passed the v2/v3 allowlist. Logical equality
// permits an index-only upgrade without relying on database page layout.
func compareSlots(ctx context.Context, db *sql.DB, path string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "ATTACH DATABASE ? AS restored", path); err != nil {
		return err
	}
	for _, name := range []string{"revisions", "operations", "checkpoints", "applied", "reservations", "audit", "streams", "outbox"} {
		var different bool
		query := fmt.Sprintf(`SELECT EXISTS(SELECT * FROM main.%[1]s EXCEPT SELECT * FROM restored.%[1]s)
 OR EXISTS(SELECT * FROM restored.%[1]s EXCEPT SELECT * FROM main.%[1]s)`, name)
		if err = conn.QueryRowContext(ctx, query).Scan(&different); err != nil {
			return err
		}
		if different {
			return ErrDiverged
		}
	}
	return nil
}
