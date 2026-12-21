package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
)

// One private test directory, three resource files independent of SQLite.
// One lock protects the snapshot, but each resource write commits separately.
// The fault points kill the process without releasing the lock explicitly.
type limitSimulator struct {
	dir, fault string
	undos      []string
	seals      int
}

func (s *limitSimulator) cut(name string) {
	if s.fault == name {
		os.Exit(34)
	}
}

func (s *limitSimulator) locked(ctx context.Context, fn func(*os.File) error) error {
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(d)
}

func limitPath(d *os.File, i int) string {
	return filepath.Join(d.Name(), fmt.Sprintf("pool-%d.json", i))
}

func writeLimit(d *os.File, i int, e multi.Receipt) error {
	f, err := os.CreateTemp(d.Name(), ".writing-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := errors.Join(json.NewEncoder(f).Encode(e), f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), limitPath(d, i)); err != nil {
		return err
	}
	return d.Sync()
}

func readLimits(d *os.File) ([]multi.Receipt, error) {
	out := make([]multi.Receipt, 3)
	for i := range out {
		b, err := os.ReadFile(limitPath(d, i))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Only the test's live dispatch path has this method. Recovery never gets
// a forward grant, even when SQLite still says Applying.
func (s *limitSimulator) apply(ctx context.Context, r op.Record, i int, old, next multi.Limit) error {
	return s.locked(ctx, func(d *os.File) error {
		all, err := readLimits(d)
		if err != nil {
			return err
		}
		e := all[i]
		if !r.Claimed || r.Phase != op.Applying || !time.Now().Before(r.Request.Deadline) ||
			e.Owner != multi.Writer || e.Scope != r.Request.Scope || e.Epoch != r.Plan.Epoch ||
			e.Name != r.Plan.Resources[i] || old.Name != e.Name || next.Name != e.Name ||
			e.Actual != old.Parallel || e.Generation >= r.Plan.Generation || e.Sealed {
			return op.ErrConflict
		}
		e.ID, e.Generation, e.Step = r.ID, r.Plan.Generation, multi.Applied
		e.Before, e.Target, e.Actual = e.Actual, next.Parallel, next.Parallel
		if err := writeLimit(d, i, e); err != nil {
			return err
		}
		s.cut("apply-" + e.Name)
		return nil
	})
}

func (s *limitSimulator) Seal(ctx context.Context, p recovery.Probe) (multi.Snapshot, error) {
	var v multi.Snapshot
	err := s.locked(ctx, func(d *os.File) error {
		all, err := readLimits(d)
		if err != nil {
			return err
		}
		if len(p.Resources) != len(all) {
			return op.ErrConflict
		}
		for i, e := range all {
			if e.Name != p.Resources[i] || e.Scope != p.Scope || e.Owner != multi.Writer || e.Epoch != p.Epoch ||
				e.Generation != 0 && (e.Generation != p.Generation || e.ID != p.ID) {
				return op.ErrConflict
			}
			if !e.Sealed {
				if e.Generation == 0 {
					e.ID, e.Generation, e.Step, e.Before = p.ID, p.Generation, multi.Untouched, e.Actual
				}
				e.Sealed = true
				if err := writeLimit(d, i, e); err != nil {
					return err
				}
				s.cut("seal-" + e.Name)
			}
		}
		v.Receipts, err = readLimits(d)
		if err != nil {
			return err
		}
		s.seals++
		v.Recorded = time.Now()
		v.Expires = v.Recorded.Add(time.Minute)
		switch s.fault {
		case "owner":
			v.Receipts[2].Owner = "foreign"
		case "unsealed":
			v.Receipts[1].Sealed = false
		case "swapped":
			v.Receipts[1], v.Receipts[2] = v.Receipts[2], v.Receipts[1]
		case "wrong-target":
			v.Receipts[1].Target++
		case "shorter":
			e := &v.Receipts[1]
			e.Step, e.Actual, e.Target = multi.Untouched, e.Before, 0
		case "stale":
			v.Recorded = v.Recorded.Add(-time.Hour)
		case "missing":
			v.Receipts = v.Receipts[:2]
		case "third":
			v.Receipts[2].Actual++
		case "bad-preimage":
			v.Receipts[0].Before++
		case "gap":
			e := &v.Receipts[0]
			e.Step, e.Actual, e.Target = multi.Untouched, e.Before, 0
		case "transfer":
			if s.seals == 2 {
				e := v.Receipts[2]
				e.Owner = "other"
				return writeLimit(d, 2, e)
			}
		case "lost-verification":
			if len(s.undos) > 0 {
				return errors.New("verification unavailable")
			}
		}
		return nil
	})
	return v, err
}

func (s *limitSimulator) Undo(ctx context.Context, v multi.Snapshot, name string) error {
	return s.locked(ctx, func(d *os.File) error {
		s.cut("before-undo")
		if s.fault == "no-progress" {
			return nil // a positive reply without a write cannot count as success
		}
		all, err := readLimits(d)
		if err != nil {
			return err
		}
		if !slices.Equal(all, v.Receipts) || !time.Now().Before(v.Expires) {
			return op.ErrConflict
		}
		for i, e := range all {
			if e.Name != name {
				continue
			}
			if e.Owner != multi.Writer || !e.Sealed || e.Step != multi.Applied || e.Actual != e.Target {
				return op.ErrConflict
			}
			e.Step, e.Actual = multi.Undone, e.Before
			if err := writeLimit(d, i, e); err != nil {
				return err
			}
			s.undos = append(s.undos, name)
			s.cut("undo-" + name)
			if s.fault == "lost-reply" {
				return errors.New("reply lost")
			}
			return nil
		}
		return op.ErrConflict
	})
}
