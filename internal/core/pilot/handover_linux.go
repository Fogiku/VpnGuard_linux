package pilot

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

// Transfer binds the new epoch to a fresh read of a stable profile.
// The executor must recheck the preconditions under its own mutation lock.
type Transfer struct {
	Before    Observation
	NextEpoch int64
}

type TransferExecutor interface {
	Executor
	TransferEpoch(context.Context, Transfer) error
}

// Handover requires the previous fleet to have released the directory.
// An unfinished operation in this scope must first recover in its own epoch.
// On an ambiguous executor error, inspect the epoch before any further action.
// There is no automatic rollback to an older epoch.
func Handover(ctx context.Context, opts Options, next int64, e TransferExecutor) error {
	if next <= opts.Epoch {
		return op.ErrInvalid
	}
	if err := validate(opts, e); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	return store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
		_, before, err := openVerified(ctx, db, opts, e)
		if err != nil {
			return err
		}
		if err = e.TransferEpoch(ctx, Transfer{Before: before, NextEpoch: next}); err != nil {
			return err
		}
		opts.Epoch = next
		after, err := inspect(ctx, opts, e, before.Actual)
		if err == nil && after.Receipt != before.Receipt {
			err = state.ErrUnverified
		}
		if err != nil {
			return fmt.Errorf("epoch changed to %d but verification failed: %w", next, err)
		}
		return nil
	})
}

// A matching value alone cannot identify the latest stable operation. A
// compensation advances Desired once more after sealing the failed attempt.
func checkReceipt(ctx context.Context, db *store.Store, v Observation, version state.Version) error {
	fact := v.Receipt
	if version == (state.Version{Generation: 1}) && fact == (Effect{}) {
		return nil
	}
	if fact.Partial || !fact.Sealed || fact.ID == "" || fact.Generation <= 0 {
		return state.ErrUnverified
	}
	r, err := db.Get(ctx, fact.ID)
	if err != nil {
		return err
	}
	if !r.Terminal() || r.Request.Scope != v.Scope || r.Plan.Epoch > v.Epoch || r.Plan.Generation != fact.Generation ||
		!bytes.Equal(r.Plan.Previous, profile.Normalized(v.Scope, fact.Before)) {
		return state.ErrUnverified
	}
	expected := state.Version{Generation: uint64(fact.Generation), Revision: uint64(r.Request.Base)}
	if r.Phase == op.Committed {
		expected.Revision++
		if v.Actual != fact.Target {
			return state.ErrUnverified
		}
	} else {
		expected.Generation++
		if v.Actual != fact.Before {
			return state.ErrUnverified
		}
	}
	if expected != version || fact.Target != (config.Settings{}) && !bytes.Equal(r.Plan.Target, profile.Normalized(v.Scope, fact.Target)) {
		return state.ErrUnverified
	}
	return nil
}

// Startup and offline handover use the same durable and external checks.
func openVerified(ctx context.Context, db *store.Store, opts Options, e Executor) (*workflow.Coordinator, Observation, error) {
	c, err := workflow.Open(ctx, db, opts.Scope, opts.Baseline)
	if err != nil {
		return nil, Observation{}, err
	}
	snap := c.Snapshot()
	d, ok := snap.Target.Get(state.Desired)
	if !ok {
		return nil, Observation{}, state.ErrStale
	}
	v, err := inspect(ctx, opts, e, snap.Active.Settings)
	if err != nil {
		return nil, Observation{}, err
	}
	if err = checkReceipt(ctx, db, v, d.Version); err != nil {
		return nil, Observation{}, err
	}
	return c, v, nil
}

func inspect(ctx context.Context, opts Options, e Executor, expected config.Settings) (Observation, error) {
	start := time.Now()
	v, err := e.Inspect(ctx, opts.Scope)
	if err != nil {
		return Observation{}, err
	}
	if !v.valid(opts.Scope, opts.Epoch, start) || v.Actual != expected {
		return Observation{}, state.ErrUnverified
	}
	return v, ctx.Err()
}
