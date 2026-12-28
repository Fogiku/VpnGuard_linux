package routing

import (
	"cmp"
	"slices"
)

// ConnectionObservation is provided by the trusted tracker. Seen and Until
// bound the freshness of the observed path, in UTC Unix seconds. A missing
// observation is never interpreted as an implicit direct connection.
type ConnectionObservation struct {
	Connection  Connection
	Actual      Action
	Exit        string
	Seen, Until int64
}

// ActivePolicy is the independently confirmed fence and forwarding lifetime
// of one profile. Rechecks can shorten but never extend an existing pin.
type ActivePolicy struct {
	Fence       Fence
	From, Until int64
	Up          map[string]bool
}

type Transition struct {
	ID     string
	Change Change
	// Target is advisory for Reconnect. Only Keep issues a usable pin.
	Target Decision
	Next   Pin
	Cause  error
}

// ReviewConnections considers one complete profile snapshot. The caller
// serializes changes with the profile owner. A batch error invalidates the
// entire result. Individual missing, expired or changed paths are blocked
// independently of healthy connections. Returns the earliest mandatory
// recheck of a retained connection, or zero when none survive.
func (s Profiles) ReviewConnections(active ActivePolicy, pins []Pin, observations []ConnectionObservation, now int64) ([]Transition, int64, error) {
	const capacity = 4096
	if len(pins) > capacity || len(observations) > len(pins) || now <= 0 || now > maxCounter ||
		active.From <= 0 || active.Until <= active.From || active.Until > maxCounter {
		return nil, 0, ErrInvalid
	}
	p := s.plans[active.Fence.Scope]
	if p == nil || p.Preconditions() != active.Fence {
		return nil, 0, ErrStale
	}
	ordered := slices.Clone(pins)
	slices.SortFunc(ordered, func(a, b Pin) int { return cmp.Compare(a.original.ID, b.original.ID) })
	byID := make(map[string]ConnectionObservation, len(observations))
	for _, o := range observations {
		key := o.Connection.ID
		if _, ok := byID[key]; ok {
			return nil, 0, ErrConflict
		}
		byID[key] = o
	}
	var next int64
	dns := p.NextDNSChange(now)
	out := make([]Transition, 0, len(pins))
	for i, pin := range ordered {
		key := pin.original.ID
		if key == "" || pin.fence.Scope != active.Fence.Scope {
			return nil, 0, ErrScope
		}
		if i > 0 && ordered[i-1].original.ID == key {
			return nil, 0, ErrConflict
		}
		o, ok := byID[key]
		delete(byID, key)
		t := Transition{ID: key, Change: Stop, Target: Decision{Action: Block}}
		switch {
		case !ok, now < active.From, now >= active.Until, o.Seen < pin.checked, o.Seen > now, now >= o.Until, o.Until > maxCounter:
			t.Cause = ErrStale
		case o.Actual != pin.decision.Action || o.Exit != pin.decision.Exit:
			t.Cause = ErrConflict
		default:
			t.Change, t.Target, t.Next, t.Cause = s.Review(pin, active.Fence, o.Connection, active.Up, now)
			if t.Change == Keep {
				t.Next.expires = min(t.Next.expires, active.Until)
				check := min(t.Next.expires, o.Until)
				if dns != 0 {
					check = min(dns, check)
				}
				if next == 0 || check < next {
					next = check
				}
			}
		}
		out = append(out, t)
	}
	if len(byID) != 0 {
		return nil, 0, ErrConflict
	}
	return out, next, nil
}

// ValidObservation accepts only a concrete path or an explicit block.
// An observed choice can never include a hypothetical fallback.
func (t Target) ValidObservation() bool {
	return t.Reserve == "" && t.valid()
}
