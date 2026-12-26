// Package pilot composes the isolated stage 03 probe-pool exercise. It is
// used by the opt-in isolated Core build, never by the gateway.
package pilot

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/reconcile"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/workflow"
)

const Writer = "pool.executor"

var ErrPartial = errors.New("executor recorded a partial effect")

type Observation struct {
	Scope, Owner      string
	Epoch             int64
	Actual            config.Settings
	Recorded, Expires time.Time
	Receipt           Effect
}

// Effect identifies the executor's independently persisted write. A sealed
// grant with zero Target was closed before any write.
type Effect struct {
	ID              string
	Generation      int64
	Before, Target  config.Settings
	Sealed, Partial bool
}

// Compensation authorizes only the inverse of this precise partial effect.
// The executor must match all fields again under its mutation lock.
type Compensation struct {
	Probe  recovery.Probe
	Effect Effect
	Actual config.Settings
	Until  time.Time
}

// Change is a single-use grant. The executor rechecks ownership, generation,
// deadline and the observed value under its own mutation lock.
type Change struct {
	Probe         recovery.Probe
	Before, After config.Settings
	Until         time.Time
}

type Executor interface {
	Inspect(context.Context, string) (Observation, error)
	Apply(context.Context, Change) error
	// Seal must close the grant against late writes before observing.
	Seal(context.Context, recovery.Probe) (Observation, error)
	Undo(context.Context, Compensation) error
}

func (v Observation) valid(scope string, epoch int64, start time.Time) bool {
	now := time.Now()
	return v.Scope == scope && v.Owner == Writer && v.Epoch == epoch && epoch > 0 &&
		!v.Recorded.Before(start) && !v.Recorded.After(now) && now.Before(v.Expires)
}

// Build a fresh read-only comparison view. It never writes Applied.
func comparison(d state.Record, v Observation) (reconcile.Input, error) {
	obj, err := state.New(d.Key, state.Owners{Desired: "config", Applied: "operation", Observed: profile.Reader, Runtime: "services", Recovery: "journal"})
	if err != nil {
		return reconcile.Input{}, err
	}
	now := time.Now()
	if err = obj.Publish(d, now); err != nil {
		return reconcile.Input{}, err
	}
	seen := state.Record{Key: d.Key, Kind: state.Observed, Owner: profile.Reader, Source: "collector", Version: d.Version,
		Recorded: v.Recorded, Expires: v.Expires, Digest: sha256.Sum256(profile.Normalized(v.Scope, v.Actual))}
	if err = obj.Publish(seen, now); err != nil {
		return reconcile.Input{}, err
	}
	return reconcile.Input{Key: d.Key, Snapshot: obj.Snapshot(now), Owner: v.Owner, Epoch: uint64(v.Epoch), Enabled: true}, nil
}

type Result struct {
	ID     string
	Phase  op.Phase
	Replay bool
	Err    error
}

func (o *Owner) apply(ctx context.Context, probe recovery.Probe, d state.Record, before config.Settings, cmd workflow.Command) (*reconcile.Repair, error) {
	start := time.Now()
	view, err := o.exec.Inspect(ctx, probe.Scope)
	if err != nil {
		return nil, err
	}
	if !view.valid(probe.Scope, probe.Epoch, start) {
		return nil, state.ErrUnverified
	}
	// Never overwrite a third state just because it differs from the target.
	if view.Actual != before {
		return nil, op.ErrConflict
	}
	in, err := comparison(d, view)
	if err != nil {
		return nil, err
	}
	plan, err := reconcile.Build(Writer, time.Now(), []reconcile.Input{in}, 1)
	if err != nil {
		return nil, err
	}
	if len(plan.Repairs) != 1 || !plan.Repairs[0].StillNeeded(in, time.Now()) {
		return nil, state.ErrUnverified
	}
	until := view.Expires
	if cmd.Deadline.Before(until) {
		until = cmd.Deadline
	}
	if !time.Now().Before(until) {
		return nil, op.ErrExpired
	}
	change := Change{Probe: probe, Before: before, After: cmd.Request.Settings, Until: until}
	return &plan.Repairs[0], o.exec.Apply(ctx, change)
}

// execute runs on the single owner worker. No blind retries, even when the
// executor loses its reply. Read-back decides the durable outcome.
func (o *Owner) execute(ctx context.Context, cmd workflow.Command) Result {
	cmd.Epoch = o.opts.Epoch
	r, grant, err := o.c.Start(ctx, cmd)
	if !grant {
		return Result{ID: r.ID, Phase: r.Phase, Replay: err == nil, Err: err}
	}
	probe := recovery.Probe{ID: r.ID, Scope: o.opts.Scope, Epoch: r.Plan.Epoch, Generation: r.Plan.Generation, Resources: r.Plan.Resources}
	snap := o.c.Snapshot()
	d, _ := snap.Target.Get(state.Desired)
	o.progress(r)
	repair, applyErr := o.apply(ctx, probe, d, snap.Active.Settings, cmd)
	effect := time.Now()
	// If no action was authorized, even a coincidentally matching observation
	// cannot commit this command. Undo only the executor's own partial write.
	if repair == nil || errors.Is(applyErr, ErrPartial) {
		cancelled, err := o.c.Cancel(ctx, r.ID)
		if err != nil {
			return Result{ID: r.ID, Phase: r.Phase, Err: errors.Join(applyErr, err)}
		}
		o.progress(cancelled)
		r = cancelled
	}
	var verified Observation
	next, err := o.c.Check(ctx, r.ID, func(ctx context.Context, p recovery.Probe) (config.Settings, op.Evidence, error) {
		if repair != nil && !errors.Is(applyErr, ErrPartial) {
			o.progress(op.Record{ID: p.ID, Phase: op.Verifying})
		}
		v, f, err := o.readBack(ctx, p, r, nil)
		if err == nil && repair != nil && v.Actual == cmd.Request.Settings {
			after, e := comparison(d, v)
			if e != nil || !repair.Verified(after, effect, time.Now()) {
				err = state.ErrUnverified
			}
		}
		if err == nil {
			verified = v
		}
		return v.Actual, f, err
	})
	if next.ID == "" {
		next = r
	}
	if next.Phase == op.Committed {
		applyErr = nil
		// Publish the read-back already verified by Check before the
		// worker wakes subscribers and acknowledges the commit. The next
		// heartbeat can stall independently and must not gate the reply.
		if err == nil {
			err = o.publish(op.Record{}, verified)
		}
	}
	return Result{ID: r.ID, Phase: next.Phase, Err: errors.Join(applyErr, err)}
}
