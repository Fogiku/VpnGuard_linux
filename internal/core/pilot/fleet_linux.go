package pilot

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"vpnguard/internal/core/kernel/services"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
)

const MaxProfiles = 64

// RunFleet owns one directory for all profiles. The timeout is shared for
// startup. Each profile has its own queue and single worker. A worker failure
// stops the whole fleet before the directory can be acquired again.
func RunFleet(ctx context.Context, owners ...*Owner) error {
	return runFleet(ctx, nil, owners, Maintenance{})
}

// WithFleet runs one dependent task after all owners in a dedicated store
// recover. Returning from the task stops the fleet. If a worker exits first
// the task must honor cancellation. Hold the store lock until both the task
// and all workers have returned, including on failure.
func WithFleet(ctx context.Context, use func(context.Context) error, owners ...*Owner) error {
	if use == nil {
		return op.ErrInvalid
	}
	return runFleet(ctx, use, owners, Maintenance{})
}

func runFleet(ctx context.Context, use func(context.Context) error, owners []*Owner, maintenance Maintenance) error {
	if err := maintenance.prepare(); err != nil {
		return err
	}
	if len(owners) == 0 || len(owners) > MaxProfiles || owners[0] == nil {
		return op.ErrInvalid
	}
	opts := owners[0].opts
	byScope := make(map[string]*Owner, len(owners))
	for _, o := range owners {
		if o == nil || o.ready == nil || o.opts.Directory != opts.Directory || o.opts.Timeout != opts.Timeout {
			return op.ErrInvalid
		}
		if byScope[o.opts.Scope] != nil {
			return op.ErrConflict
		}
		byScope[o.opts.Scope] = o
	}
	owners = slices.Clone(owners)
	slices.SortFunc(owners, func(a, b *Owner) int { return strings.Compare(a.opts.Scope, b.opts.Scope) })
	if err := reserve(owners); err != nil {
		return err
	}
	return store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
		if use != nil {
			scopes := make([]string, len(owners))
			for i, o := range owners {
				scopes[i] = o.opts.Scope
			}
			if err := db.CheckScopes(ctx, scopes); err != nil {
				return err
			}
		}
		// Check before recovery can contact an executor or change a checkpoint.
		for _, o := range owners {
			if err := handoverBarrier(ctx, db, o.opts.Scope); err != nil {
				return fmt.Errorf("%s: %w", o.opts.Scope, err)
			}
		}
		if maintenance.Backups != nil {
			check, cancel := context.WithTimeout(ctx, backupTimeout)
			err := maintenance.Backups.VerifyLive(check, db, time.Now())
			cancel()
			if err != nil {
				return fmt.Errorf("backup preflight: %w", err)
			}
		}
		life, stop := context.WithCancel(ctx)
		defer stop()
		gate := recovery.Service(db, func(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
			o := byScope[p.Scope]
			if o == nil || p.Epoch != o.opts.Epoch {
				return op.Evidence{}, state.ErrOwner
			}
			return o.recoverProbe(ctx, db, p)
		})
		pool := services.Service{ID: "pool", Version: 1, Requires: []services.Dependency{{ID: recovery.ServiceID, Version: 1}},
			Start: func(ctx context.Context) error {
				for _, o := range owners {
					c, v, err := openVerified(ctx, db, o.opts, o.exec)
					if err != nil {
						return fmt.Errorf("%s: %w", o.opts.Scope, err)
					}
					o.c = c
					if err = o.publish(op.Record{}, v); err != nil {
						return fmt.Errorf("%s: %w", o.opts.Scope, err)
					}
				}
				return nil
			}, Stop: func(context.Context) error { stop(); return nil }}
		plan, err := services.Compile([]services.Service{pool, gate})
		if err != nil {
			return err
		}
		var workers, task sync.WaitGroup
		var running bool
		var taskErr, maintenanceErr error
		failures := make([]error, len(owners))
		err = plan.Run(life, opts.Timeout, opts.Timeout, func(boot context.Context, _ []services.Failure) error {
			if err := maintenance.pass(boot, db, true); err != nil {
				return err
			}
			// Publish readiness together. A short lease may have expired
			// while another profile opened. Use the same order as reserve.
			for _, o := range owners {
				o.mu.Lock()
				defer o.mu.Unlock()
			}
			for _, o := range owners {
				if _, fresh := o.statusLocked().Views.Get(state.Runtime); !fresh {
					return fmt.Errorf("%s: %w", o.opts.Scope, state.ErrStale)
				}
			}
			if err := boot.Err(); err != nil {
				return err
			}
			running = true
			for i, o := range owners {
				o.life = life
				o.journal = db
				close(o.ready)
				workers.Go(func() {
					defer stop()
					if e := o.loop(life); e != nil {
						failures[i] = fmt.Errorf("%s: %w", o.opts.Scope, e)
					}
				})
			}
			workers.Go(func() {
				defer stop()
				maintenanceErr = maintenance.loop(life, db, opts.Timeout)
			})
			if use != nil {
				task.Go(func() {
					defer stop()
					taskErr = use(life)
				})
			}
			return nil
		})
		stop()
		workers.Wait()
		for _, o := range owners {
			o.drain()
		}
		task.Wait()
		for _, o := range owners {
			o.reads.Wait()
		}
		// Once all workers have stopped, even a cancelled command may have
		// a durable reservation. Expose that checkpoint until the next run.
		if running || errors.Is(err, recovery.ErrPending) {
			poll, cancel := context.WithTimeout(context.WithoutCancel(ctx), opts.Timeout)
			defer cancel()
			err = errors.Join(err, showPending(poll, db, byScope))
		}
		return errors.Join(err, taskErr, maintenanceErr, errors.Join(failures...))
	})
}

// Lock in scope order, so overlapping calls cannot deadlock or reserve only
// part of a fleet. Each Owner is single-use, including after failed startup.
func reserve(owners []*Owner) error {
	for _, o := range owners {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.started {
			return op.ErrConflict
		}
	}
	for _, o := range owners {
		o.started = true
	}
	return nil
}

func showPending(ctx context.Context, db *store.Store, byScope map[string]*Owner) error {
	after := ""
	for {
		ids, err := db.Pending(ctx, after)
		if err != nil || len(ids) == 0 {
			return err
		}
		for _, id := range ids {
			after = id
			r, e := db.Get(ctx, id)
			if e != nil {
				return e
			}
			if o := byScope[r.Request.Scope]; o != nil {
				if e = o.publish(r, Observation{}); e != nil {
					return e
				}
			}
		}
	}
}
