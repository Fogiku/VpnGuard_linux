package pilot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
)

func (o *Owner) recoverProbe(ctx context.Context, db *store.Store, p recovery.Probe) (op.Evidence, error) {
	if p.Scope != o.opts.Scope || p.Epoch != o.opts.Epoch {
		return op.Evidence{}, state.ErrOwner
	}
	r, err := db.Get(ctx, p.ID)
	if err != nil {
		return op.Evidence{}, err
	}
	_, fact, err := o.readBack(ctx, p, r, db)
	return fact, err
}

// seal closes the original grant, including when a partial effect remains.
// The executor receives no target or preimage to echo back as evidence.
func (o *Owner) seal(ctx context.Context, p recovery.Probe, r op.Record) (Observation, error) {
	if r.Terminal() || r.ID != p.ID || r.Request.Scope != p.Scope || r.Plan.Generation != p.Generation ||
		r.Plan.Epoch != p.Epoch || !slices.Equal(p.Resources, r.Plan.Resources) ||
		len(p.Resources) != 1 || p.Resources[0] != "probe-pool/"+p.Scope ||
		!bytes.Equal(r.Request.Candidate, r.Plan.Target) ||
		r.Request.Base == 0 && !bytes.Equal(profile.Normalized(p.Scope, o.opts.Baseline), r.Plan.Previous) {
		return Observation{}, op.ErrConflict
	}
	start := time.Now()
	v, err := o.exec.Seal(ctx, p)
	if err != nil {
		// Executor errors can never request cancellation from the journal.
		return Observation{}, fmt.Errorf("seal pool: %w", err)
	}
	e := v.Receipt
	if !v.valid(p.Scope, p.Epoch, start) || !v.Recorded.After(r.Updated) ||
		!e.Sealed || e.ID != p.ID || e.Generation != p.Generation ||
		!bytes.Equal(profile.Normalized(p.Scope, e.Before), r.Plan.Previous) {
		return Observation{}, state.ErrUnverified
	}
	if e.Target == (config.Settings{}) {
		if e.Partial || v.Actual != e.Before {
			return Observation{}, state.ErrUnverified
		}
		return v, nil
	}
	if !r.Claimed || !bytes.Equal(profile.Normalized(p.Scope, e.Target), r.Plan.Target) {
		return Observation{}, state.ErrUnverified
	}
	if e.Partial {
		// This simulator can only interrupt after changing parallelism.
		mixed := e.Before
		mixed.Parallel = e.Target.Parallel
		if mixed == e.Before || mixed == e.Target || v.Actual != mixed {
			return Observation{}, state.ErrUnverified
		}
	} else if v.Actual != e.Target && (!r.Cancelled || v.Actual != e.Before) {
		return Observation{}, state.ErrUnverified
	}
	return v, nil
}

// readBack runs under the single owner. Live cancellation was just persisted
// by the coordinator. At startup require the same durable decision before
// issuing a fresh, short-lived inverse grant. Never retry Apply or infer the
// outcome of Undo from its reply.
func (o *Owner) readBack(ctx context.Context, p recovery.Probe, r op.Record, db *store.Store) (Observation, op.Evidence, error) {
	v, err := o.seal(ctx, p, r)
	if err != nil {
		return v, op.Evidence{}, err
	}
	if v.Receipt.Partial {
		if !r.Cancelled {
			if db != nil {
				return v, op.Evidence{}, recovery.ErrNeedsCancel
			}
			return v, op.Evidence{}, ErrPartial
		}
		if db != nil {
			// Compare the checkpoint again after the external read. Already
			// cancelled records retain their timestamp and audit sequence.
			if _, err := db.CancelPending(ctx, r); err != nil {
				return v, op.Evidence{}, err
			}
		}
		undoErr := o.exec.Undo(ctx, Compensation{Probe: p, Effect: v.Receipt, Actual: v.Actual, Until: v.Expires})
		after, err := o.seal(ctx, p, r)
		if err != nil || after.Receipt.Partial || after.Actual != v.Receipt.Before || after.Receipt.Target != v.Receipt.Target {
			return after, op.Evidence{}, errors.Join(undoErr, err, state.ErrUnverified)
		}
		v = after
	}
	return v, op.Evidence{ID: p.ID, Epoch: p.Epoch, Generation: p.Generation,
		Digest: op.Digest(profile.Normalized(v.Scope, v.Actual)), Recorded: v.Recorded, Expires: v.Expires, Fenced: true, Verified: true}, nil
}
