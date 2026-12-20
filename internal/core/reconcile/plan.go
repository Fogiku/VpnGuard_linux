// Package reconcile compares K03 snapshots without acquiring resources,
// changing Linux state, or publishing Applied.
package reconcile

import (
	"cmp"
	"errors"
	"slices"
	"time"

	"vpnguard/internal/core/state"
)

const (
	MaxObjects = 256
	MaxRepairs = 32
)

var (
	ErrInvalid = errors.New("invalid or duplicate reconciliation input")
	ErrLimit   = errors.New("reconciliation budget exceeded")
)

// Input pairs the snapshot with the resource's actual authority, supplied by
// the trusted caller. The producer of a state record is not a resource owner.
type Input struct {
	Key      state.Key
	Snapshot state.Snapshot
	Owner    string
	Epoch    uint64
	Enabled  bool
}

type Status string

const (
	Blocked  Status = "blocked"
	Foreign  Status = "foreign"
	Recovery Status = "recovery"
	Observe  Status = "observe"
	Confirm  Status = "confirm"
	Current  Status = "current"
	Drift    Status = "drift"
)

type Finding struct {
	Key    state.Key
	Status Status
	// A foreign resource can drift without being eligible for repair.
	DriftSeen bool
}

// Repair binds a proposed change to one specific observation and ownership
// epoch. An executor must still fence ownership at the point of mutation.
type Repair struct {
	desired, observed state.Record
	owner             string
	epoch             uint64
}

func (r Repair) Target() state.Record { return r.desired }
func (r Repair) Epoch() uint64        { return r.epoch }

type Plan struct {
	Findings []Finding
	Repairs  []Repair
}

func compareKey(a, b state.Key) int {
	return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Type, b.Type), cmp.Compare(a.ID, b.ID))
}

// Build never returns a truncated set of repairs. On repair overflow the
// complete diagnostics remain available, but the actionable list is empty.
func Build(owner string, now time.Time, inputs []Input, budget int) (Plan, error) {
	if len(inputs) > MaxObjects || budget < 0 || budget > MaxRepairs {
		return Plan{}, ErrLimit
	}
	if owner == "" || now.IsZero() {
		return Plan{}, ErrInvalid
	}
	ordered := slices.Clone(inputs)
	slices.SortFunc(ordered, func(a, b Input) int { return compareKey(a.Key, b.Key) })
	var plan Plan
	overflow := false
	for i, in := range ordered {
		if i > 0 && in.Key == ordered[i-1].Key {
			return Plan{}, ErrInvalid
		}
		f, r, err := inspect(owner, now, in)
		if err != nil {
			return Plan{}, err
		}
		plan.Findings = append(plan.Findings, f)
		if f.Status == Drift {
			if len(plan.Repairs) == budget {
				overflow = true
				continue
			}
			plan.Repairs = append(plan.Repairs, r)
		}
	}
	if overflow {
		plan.Repairs = nil
		return plan, ErrLimit
	}
	return plan, nil
}

func inspect(owner string, now time.Time, in Input) (Finding, Repair, error) {
	d, target := in.Snapshot.Get(state.Desired)
	if !target || d.Key != in.Key || d.Recorded.After(now) {
		return Finding{}, Repair{}, ErrInvalid
	}
	a, applied := in.Snapshot.Get(state.Applied)
	o, observed := in.Snapshot.Get(state.Observed)
	_, recovery := in.Snapshot.Get(state.Recovery)
	fresh := observed && !o.Recorded.After(now) && now.Before(o.Expires)
	f := Finding{Key: d.Key, DriftSeen: fresh && d.Digest != o.Digest}
	switch {
	case in.Owner == "" || in.Epoch == 0 || !in.Enabled:
		f.Status = Blocked
	case in.Owner != owner:
		f.Status = Foreign
	case recovery:
		f.Status = Recovery
	case !fresh || o.Owner == d.Owner || o.Owner == owner:
		f.Status = Observe
	// Applied is published after its independent observation. A matching
	// observation remains valid until expiry. An older mismatch cannot
	// authorize a repair of a more recently confirmed state.
	case applied && o.Digest != a.Digest && o.Recorded.Before(a.Recorded):
		f.Status = Observe
	case f.DriftSeen:
		f.Status = Drift
		return f, Repair{d, o, owner, in.Epoch}, nil
	case !applied || a.Digest != d.Digest:
		// Target already observed. Only a metadata check is needed.
		f.Status = Confirm
	default:
		f.Status = Current
	}
	return f, Repair{}, nil
}

// StillNeeded rejects changed inputs even if the new snapshot also drifts.
func (r Repair) StillNeeded(in Input, now time.Time) bool {
	f, proposed, err := inspect(r.owner, now, in)
	return err == nil && f.Status == Drift && r == proposed
}

// Verified requires a fresh, independent read-back after the simulated
// effect. Verification alone does not grant the right to commit metadata.
func (r Repair) Verified(in Input, effect, now time.Time) bool {
	if effect.Before(r.observed.Recorded) || !effect.Before(r.observed.Expires) || effect.After(now) || in.Epoch != r.epoch {
		return false
	}
	f, _, err := inspect(r.owner, now, in)
	if err != nil || (f.Status != Confirm && f.Status != Current) {
		return false
	}
	d, _ := in.Snapshot.Get(state.Desired)
	o, _ := in.Snapshot.Get(state.Observed)
	return d == r.desired && o.Owner == r.observed.Owner && o.Recorded.After(effect)
}
