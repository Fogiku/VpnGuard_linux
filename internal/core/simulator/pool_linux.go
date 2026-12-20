// Package simulator models one probe pool on disk, independently of Core's
// SQLite database. Only the test harness uses it. No network effects occur.
package simulator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/recovery"
)

// Pool uses a separate, trusted private directory. The simulated resource
// and latest effect receipt share one atomic file. This is not a Linux WAL.
type Pool struct{ Directory string }
type Receipt struct {
	Scope, Owner           string
	Epoch                  int64
	Generation             int64
	ID                     string
	Before, Target, Actual config.Settings
	Partial, Sealed        bool
	Writes, Undos          uint64
}

func (s Pool) update(ctx context.Context, init bool, fn func(*Receipt) error) (Receipt, error) {
	var r Receipt
	dir, err := os.Open(s.Directory)
	if err != nil {
		return r, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return r, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return r, op.ErrInvalid
	}
	// Inspect and Receipt may overlap after a command reply. A mutation
	// (including sealing and epoch transfer) always requires sole access.
	mode := syscall.LOCK_EX
	if !init && fn == nil {
		mode = syscall.LOCK_SH
	}
	if err = syscall.Flock(int(dir.Fd()), mode|syscall.LOCK_NB); err != nil {
		return r, err
	}
	path := filepath.Join(s.Directory, "pool.json")
	data, err := os.ReadFile(path)
	if init {
		if err == nil {
			return r, os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			return r, err
		}
	} else {
		if err != nil {
			return r, err
		}
		if json.Unmarshal(data, &r) != nil || r.Scope == "" || r.Epoch <= 0 || r.Generation < 0 {
			return r, op.ErrInvalid
		}
	}
	if err = ctx.Err(); err != nil {
		return r, err
	}
	if fn == nil {
		return r, nil
	}
	if err = fn(&r); err != nil {
		return r, err
	}
	f, err := os.CreateTemp(s.Directory, ".receipt-")
	if err != nil {
		return r, err
	}
	defer os.Remove(f.Name())
	if err = errors.Join(json.NewEncoder(f).Encode(r), f.Sync(), f.Close()); err != nil {
		return r, err
	}
	if err = ctx.Err(); err != nil {
		return r, err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return r, err
	}
	return r, dir.Sync()
}

func (s Pool) Init(ctx context.Context, scope string, epoch int64, actual config.Settings) error {
	if _, err := config.New(scope, config.Revision{Settings: actual}); err != nil || epoch <= 0 {
		return op.ErrInvalid
	}
	_, err := s.update(ctx, true, func(r *Receipt) error {
		*r = Receipt{Scope: scope, Epoch: epoch, Owner: pilot.Writer, Actual: actual}
		return nil
	})
	return err
}

func (s Pool) Receipt(ctx context.Context) (Receipt, error) { return s.update(ctx, false, nil) }

func (s Pool) Transfer(ctx context.Context, owner string, epoch int64) error {
	_, err := s.update(ctx, false, func(r *Receipt) error {
		if owner == "" || epoch <= r.Epoch {
			return op.ErrInvalid
		}
		r.Owner, r.Epoch = owner, epoch
		return nil
	})
	return err
}

func (r Receipt) effect() pilot.Effect {
	return pilot.Effect{ID: r.ID, Generation: r.Generation, Before: r.Before, Target: r.Target, Partial: r.Partial, Sealed: r.Sealed}
}

func (r Receipt) observation() pilot.Observation {
	now := time.Now().UTC()
	return pilot.Observation{Scope: r.Scope, Owner: r.Owner, Epoch: r.Epoch, Actual: r.Actual, Receipt: r.effect(), Recorded: now, Expires: now.Add(10 * time.Second)}
}

func (s Pool) Inspect(ctx context.Context, scope string) (pilot.Observation, error) {
	r, err := s.Receipt(ctx)
	if err != nil {
		return pilot.Observation{}, err
	}
	if scope != r.Scope {
		return pilot.Observation{}, op.ErrConflict
	}
	return r.observation(), nil
}

func (r Receipt) permits(p recovery.Probe) bool {
	return r.Scope == p.Scope && p.ID != "" && p.Epoch == r.Epoch && p.Generation > 0 && r.Owner == pilot.Writer &&
		len(p.Resources) == 1 && p.Resources[0] == "probe-pool/"+r.Scope
}

func (s Pool) Apply(ctx context.Context, c pilot.Change) error { return s.write(ctx, c, false) }

// ApplyPartial is a fault injector. Apply only the parallelism field of a
// two-field edit and durably retain the old settings for compensation.
func (s Pool) ApplyPartial(ctx context.Context, c pilot.Change) error { return s.write(ctx, c, true) }

func (s Pool) write(ctx context.Context, c pilot.Change, partial bool) error {
	if _, err := config.New(c.Probe.Scope, config.Revision{Settings: c.After}); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, c.Until)
	defer cancel()
	_, err := s.update(ctx, false, func(r *Receipt) error {
		p := c.Probe
		if !r.permits(p) || p.Generation <= r.Generation || r.Actual != c.Before || r.Partial || r.Generation != 0 && !r.Sealed {
			return op.ErrConflict
		}
		if !time.Now().Before(c.Until) {
			return op.ErrExpired
		}
		if partial && (c.After.Parallel == c.Before.Parallel || c.After.TimeoutMS == c.Before.TimeoutMS) {
			return op.ErrInvalid
		}
		r.Before, r.Target, r.Actual = r.Actual, c.After, c.After
		r.Generation, r.ID, r.Sealed, r.Partial = p.Generation, p.ID, false, partial
		if partial {
			r.Actual.TimeoutMS = r.Before.TimeoutMS
		}
		r.Writes++
		return nil
	})
	if err == nil && partial {
		return pilot.ErrPartial
	}
	return err
}

// Seal also closes a grant never seen by the executor. A delayed request
// cannot apply after Core has observed the previous settings and released it.
func (s Pool) Seal(ctx context.Context, p recovery.Probe) (pilot.Observation, error) {
	r, err := s.update(ctx, false, func(r *Receipt) error {
		if !r.permits(p) || p.Generation < r.Generation || p.Generation == r.Generation && p.ID != r.ID {
			return op.ErrConflict
		}
		if p.Generation > r.Generation {
			if r.Partial || r.Generation != 0 && !r.Sealed {
				return op.ErrConflict
			}
			r.Before, r.Target = r.Actual, config.Settings{}
		}
		r.Generation, r.ID, r.Sealed = p.Generation, p.ID, true
		return nil
	})
	if err != nil {
		return pilot.Observation{}, err
	}
	return r.observation(), nil
}

// Undo never accepts a probe alone. A stale grant, an intervening transfer
// or a changed receipt prevents even an otherwise valid inverse write.
func (s Pool) Undo(ctx context.Context, c pilot.Compensation) error {
	ctx, cancel := context.WithDeadline(ctx, c.Until)
	defer cancel()
	_, err := s.update(ctx, false, func(r *Receipt) error {
		p := c.Probe
		if !r.permits(p) || r.Generation != p.Generation || r.ID != p.ID || !r.Partial || !r.Sealed ||
			r.effect() != c.Effect || r.Actual != c.Actual {
			return op.ErrConflict
		}
		if !time.Now().Before(c.Until) {
			return op.ErrExpired
		}
		r.Actual, r.Partial = r.Before, false
		r.Undos++
		return nil
	})
	return err
}
