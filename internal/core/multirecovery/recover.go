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

// Snapshot covers the whole group under a common executor lock. Actual
// values must come from the resources, independently of the journal.
type Snapshot struct {
	Receipts          []Receipt
	Recorded, Expires time.Time
}

type Executor interface {
	// Seal fences even the unsent suffix against delayed requests.
	Seal(context.Context, recovery.Probe) (Snapshot, error)
	// Undo must recheck the complete snapshot, ownership and expiration
	// under the same lock before reverting exactly one named resource.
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
			return op.Evidence{ID: p.ID, Generation: p.Generation, Epoch: p.Epoch,
				Digest: op.Digest(encode(p.Scope, actual)), Recorded: view.Recorded, Expires: view.Expires, Fenced: true, Verified: true}, nil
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

// verify rejects gaps, mismatched ownership, unclaimed effects and third
// states before a single inverse can run. Never synthesize a digest from a
// checkpoint or accept a previously undone resource without durable Cancel.
func verify(v Snapshot, start time.Time, r op.Record, before, target []Limit) ([]Limit, int, error) {
	now := time.Now()
	if v.Recorded.Before(start) || !v.Recorded.After(r.Updated) || v.Recorded.After(now) ||
		!now.Before(v.Expires) || len(v.Receipts) != len(before) {
		return nil, 0, op.ErrConflict
	}
	actual := make([]Limit, len(before))
	n := 0
	for i, e := range v.Receipts {
		if !e.Sealed || e.Owner != Writer || e.ID != r.ID || e.Scope != r.Request.Scope ||
			e.Epoch != r.Plan.Epoch || e.Generation != r.Plan.Generation || e.Name != before[i].Name ||
			e.Before != before[i].Parallel || i > 0 && v.Receipts[i-1].Step > e.Step {
			return nil, 0, op.ErrConflict
		}
		switch e.Step {
		case Applied:
			if !r.Claimed || e.Target != target[i].Parallel || e.Actual != e.Target {
				return nil, 0, op.ErrConflict
			}
			n++
		case Undone:
			if !r.Claimed || !r.Cancelled || e.Target != target[i].Parallel || e.Actual != e.Before {
				return nil, 0, op.ErrConflict
			}
		case Untouched:
			if e.Target != 0 || e.Actual != e.Before {
				return nil, 0, op.ErrConflict
			}
		default:
			return nil, 0, op.ErrConflict
		}
		actual[i] = Limit{e.Name, e.Actual}
	}
	return actual, n, nil
}
