package pilot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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

var ErrHandoverPending = errors.New("profile has an unconfirmed epoch transfer")

func handoverBarrier(ctx context.Context, db *store.Store, scope string) error {
	_, pending, err := db.HandoverCheckpoint(ctx, scope)
	if err != nil {
		return err
	}
	if pending {
		return ErrHandoverPending
	}
	return nil
}

// The digest excludes the changing read timestamp and current epoch. It
// binds both allowed epochs and the exact stable state before the attempt.
func handoverDigest(opts Options, next int64, version state.Version, v Observation) ([32]byte, error) {
	b, err := json.Marshal([]any{"handover/v1", opts.Scope, opts.Epoch, next, version, v.Owner, v.Actual, v.Receipt})
	return sha256.Sum256(b), err
}

// HandoverStatus describes a point-in-time read, never a grant to write.
type HandoverStatus struct {
	Pending           bool
	Epoch             int64
	Version           state.Version
	Recorded, Expires time.Time
}

// DiagnoseHandover is read only. The caller supplies the original options and
// intended next epoch. After a lost final response Pending can already be false.
func DiagnoseHandover(ctx context.Context, opts Options, next int64, e Executor) (HandoverStatus, error) {
	var status HandoverStatus
	err := withHandover(ctx, opts, next, e, func(ctx context.Context, db *store.Store) error {
		verified, err := diagnose(ctx, db, opts, next, e)
		status = verified.status
		return err
	})
	if err != nil {
		return HandoverStatus{}, err
	}
	return status, nil
}

type handoverEvidence struct {
	status HandoverStatus
	before Observation
	marker [32]byte
}

// Diagnose under one directory lock. Two independent fresh reads must agree
// on the epoch and receipt, including when a previous reply was lost.
func diagnose(ctx context.Context, db *store.Store, opts Options, next int64, e Executor) (handoverEvidence, error) {
	marker, pending, err := db.HandoverCheckpoint(ctx, opts.Scope)
	if err != nil {
		return handoverEvidence{}, err
	}
	start := time.Now()
	first, err := e.Inspect(ctx, opts.Scope)
	if err != nil {
		return handoverEvidence{}, err
	}
	if (first.Epoch != opts.Epoch && first.Epoch != next) || !first.valid(opts.Scope, first.Epoch, start) {
		return handoverEvidence{}, state.ErrUnverified
	}
	current := opts
	current.Epoch = first.Epoch
	c, v, err := openVerified(ctx, db, current, e)
	if err != nil {
		return handoverEvidence{}, err
	}
	d, ok := c.Snapshot().Target.Get(state.Desired)
	if !ok || first.Receipt != v.Receipt || first.Actual != v.Actual || !time.Now().Before(v.Expires) {
		return handoverEvidence{}, state.ErrUnverified
	}
	if pending {
		digest, err := handoverDigest(opts, next, d.Version, v)
		if err != nil {
			return handoverEvidence{}, err
		}
		if digest != marker {
			return handoverEvidence{}, state.ErrUnverified
		}
	}
	status := HandoverStatus{Pending: pending, Epoch: v.Epoch, Version: d.Version, Recorded: v.Recorded, Expires: v.Expires}
	return handoverEvidence{status: status, before: v, marker: marker}, ctx.Err()
}

func withHandover(ctx context.Context, opts Options, next int64, e Executor, fn func(context.Context, *store.Store) error) error {
	if next <= opts.Epoch {
		return op.ErrInvalid
	}
	if err := validate(opts, e); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	return store.WithActive(ctx, opts.Directory, func(db *store.Store) error { return fn(ctx, db) })
}

// Handover requires the previous fleet to have released the directory.
// An unfinished operation in this scope must first recover in its own epoch.
func Handover(ctx context.Context, opts Options, next int64, e TransferExecutor) error {
	return withHandover(ctx, opts, next, e, func(ctx context.Context, db *store.Store) error {
		if err := handoverBarrier(ctx, db, opts.Scope); err != nil {
			return err
		}
		c, before, err := openVerified(ctx, db, opts, e)
		if err != nil {
			return err
		}
		d, ok := c.Snapshot().Target.Get(state.Desired)
		if !ok {
			return state.ErrStale
		}
		digest, err := handoverDigest(opts, next, d.Version, before)
		if err != nil {
			return err
		}
		if err = db.BeginHandover(ctx, opts.Scope, digest); err != nil {
			return err
		}
		return finishTransfer(ctx, db, opts, next, e, before, digest)
	})
}

// ResumeHandover never trusts a prior diagnosis. If the executor has already
// advanced, it confirms the existing transfer without sending it again.
func ResumeHandover(ctx context.Context, opts Options, next int64, e TransferExecutor) error {
	return withHandover(ctx, opts, next, e, func(ctx context.Context, db *store.Store) error {
		verified, err := diagnose(ctx, db, opts, next, e)
		if err != nil {
			return err
		}
		if !verified.status.Pending {
			return op.ErrConflict
		}
		if err = db.RecheckHandover(ctx, opts.Scope, verified.marker); err != nil {
			return err
		}
		return finishTransfer(ctx, db, opts, next, e, verified.before, verified.marker)
	})
}

func finishTransfer(ctx context.Context, db *store.Store, opts Options, next int64, e TransferExecutor, before Observation, digest [32]byte) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrHandoverPending, err)
	}
	if before.Epoch == opts.Epoch {
		if !time.Now().Before(before.Expires) {
			return errors.Join(ErrHandoverPending, state.ErrStale)
		}
		if err := e.TransferEpoch(ctx, Transfer{Before: before, NextEpoch: next}); err != nil {
			return errors.Join(ErrHandoverPending, err)
		}
	}
	opts.Epoch = next
	after, err := inspect(ctx, opts, e, before.Actual)
	if err == nil && after.Receipt != before.Receipt {
		err = state.ErrUnverified
	}
	if err != nil {
		return fmt.Errorf("verify transfer to epoch %d: %w", next, errors.Join(ErrHandoverPending, err))
	}
	return db.FinishHandover(ctx, opts.Scope, digest)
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
