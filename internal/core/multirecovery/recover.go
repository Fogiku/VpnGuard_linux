package multirecovery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
)

type Step uint8

// Legal order on disk is Applied*, Undone*, Untouched*. Undo proceeds
// backwards. Untouched grants have been fenced without ever being applied.
const (
	Applied Step = iota + 1
	Undone
	Untouched
)

type Receipt struct {
	Name, Scope, Owner, ID string
	Generation, Epoch      int64
	Step                   Step
	Sealed                 bool
	Before, Target, Actual uint16
}

// Snapshot covers a consistent group of fenced resources. Actual values
// come from the resources, independently of the journal. Independent
// executors also bind the observation to a recovery ownership term.
type Snapshot struct {
	Receipts          []Receipt
	Recorded, Expires time.Time
	RecoveryTerm      uint64
}

type Executor interface {
	// Seal fences even the unsent suffix against delayed requests.
	Seal(context.Context, recovery.Probe) (Snapshot, error)
	// Undo must recheck the complete snapshot, ownership and expiration
	// before reverting exactly one named resource under its writer fence.
	Undo(context.Context, Snapshot, string) error
}

// Reader is a recovery.Reader bound to a trusted scope and writer epoch.
// Its executor only receives resource names and fencing coordinates on read.
type Reader struct {
	Scope    string
	Epoch    int64
	Journal  recovery.Journal
	Executor Executor
}

func (rd Reader) Read(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
	if rd.Journal == nil || rd.Executor == nil || p.Scope != rd.Scope || p.Epoch != rd.Epoch {
		return op.Evidence{}, op.ErrConflict
	}
	r, err := rd.Journal.Get(ctx, p.ID)
	if err != nil {
		return op.Evidence{}, err
	}
	if r.Terminal() || r.ID != p.ID || r.Request.Scope != p.Scope || r.Plan.Generation != p.Generation ||
		r.Plan.Epoch != p.Epoch || !slices.Equal(r.Plan.Resources, p.Resources) {
		return op.Evidence{}, op.ErrConflict
	}
	before, target, err := decode(r)
	if err != nil {
		return op.Evidence{}, err
	}
	var expected []Receipt
	var undoErr error
	for {
		if err := ctx.Err(); err != nil {
			return op.Evidence{}, err
		}
		start := time.Now()
		p.Resources = slices.Clone(r.Plan.Resources)
		view, err := rd.Executor.Seal(ctx, p)
		if err != nil {
			return op.Evidence{}, fmt.Errorf("read limits: %w", errors.Join(err, undoErr))
		}
		actual, n, err := verify(view, start, r, before, target)
		if err != nil {
			return op.Evidence{}, errors.Join(err, undoErr)
		}
		if expected != nil && !slices.Equal(expected, view.Receipts) {
			return op.Evidence{}, errors.Join(op.ErrConflict, undoErr)
		}
		// Each successful inverse must shorten the prefix by exactly one.
		// A lost reply is harmless only if this fresh read proves progress.
		if n == 0 || n == len(before) && !r.Cancelled {
			return evidence(r, view, actual), nil
		}
		if !r.Cancelled {
			return op.Evidence{}, recovery.ErrNeedsCancel
		}
		// Already cancelled. Revalidate the durable checkpoint, active
		// revision and reservations after each read, before granting Undo.
		if _, err := rd.Journal.CancelPending(ctx, r); err != nil {
			return op.Evidence{}, fmt.Errorf("validate cancellation: %w", err)
		}
		if !time.Now().Before(view.Expires) {
			return op.Evidence{}, op.ErrExpired
		}
		expected = slices.Clone(view.Receipts)
		last := &expected[n-1]
		last.Step, last.Actual = Undone, last.Before
		undoErr = rd.Executor.Undo(ctx, view, last.Name)
	}
}

func evidence(r op.Record, v Snapshot, actual []Limit) op.Evidence {
	return op.Evidence{ID: r.ID, Generation: r.Plan.Generation, Epoch: r.Plan.Epoch,
		Digest: op.Digest(encode(r.Request.Scope, actual)), Recorded: v.Recorded, Expires: v.Expires, Fenced: true, Verified: true}
}

// verify rejects gaps, mismatched ownership, unclaimed effects and third
// states before a single inverse can run. Diagnostics name the resource
// from the trusted plan, never the unverified executor response.
func verify(v Snapshot, start time.Time, r op.Record, before, target []Limit) ([]Limit, int, error) {
	now := time.Now()
	if v.Recorded.Before(start) || !v.Recorded.After(r.Updated) || v.Recorded.After(now) ||
		!now.Before(v.Expires) {
		return nil, 0, &Issue{Reason: Stale}
	}
	if len(v.Receipts) != len(before) {
		return nil, 0, &Issue{Reason: Incomplete}
	}
	actual := make([]Limit, len(before))
	n := 0
	for i, e := range v.Receipts {
		if reason := checkReceipt(e, r, before[i], target[i]); reason != "" {
			return nil, 0, &Issue{Resource: before[i].Name, Reason: reason}
		}
		if i > 0 && v.Receipts[i-1].Step > e.Step {
			return nil, 0, &Issue{Resource: before[i].Name, Reason: OutOfOrder}
		}
		if e.Step == Applied {
			n++
		}
		actual[i] = Limit{e.Name, e.Actual}
	}
	return actual, n, nil
}

func checkReceipt(e Receipt, r op.Record, before, target Limit) Reason {
	switch {
	case e.Name != before.Name || e.Scope != r.Request.Scope || e.ID != r.ID || e.Generation != r.Plan.Generation:
		return WrongOperation
	case e.Owner != Writer || e.Epoch != r.Plan.Epoch:
		return WrongOwner
	case !e.Sealed:
		return Unfenced
	case e.Before != before.Parallel:
		return WrongPreimage
	}
	switch e.Step {
	case Applied, Undone:
		if !r.Claimed || e.Step == Undone && !r.Cancelled {
			return MissingAuthority
		}
		if e.Target != target.Parallel {
			return WrongTarget
		}
	case Untouched:
		if e.Target != 0 {
			return WrongTarget
		}
	default:
		return InvalidStep
	}
	want := e.Before
	if e.Step == Applied {
		want = e.Target
	}
	if e.Actual != want {
		return Diverged
	}
	return ""
}
