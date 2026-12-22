package v1

import (
	"context"

	"vpnguard/contracts/events"
	"vpnguard/contracts/rpc"
)

// projection is owned by a single ServePipe loop. The probe keeps only its
// latest position and the corresponding event and/or snapshot metadata.
// A new process starts empty and can be resynchronized from a snapshot.
type projection struct {
	position events.Position
	event    events.Policy
	snapshot rpc.Snapshot
}

func (s *Session) receive(ctx context.Context, call rpc.Invocation, view *projection) (rpc.Ack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx, call.Request); err != nil {
		return rpc.Ack{}, err
	}
	if s.generation == 0 {
		return rpc.Ack{}, rpc.Unavailable
	}
	old := view.position
	if old.ProfileID == "" {
		old.ProfileID = s.profileID
	}
	next := call.Position()
	if next.Sequence < old.Sequence || next.Sequence == old.Sequence && old != next ||
		next.Sequence > old.Sequence && next.EventID == old.EventID {
		return rpc.Ack{}, rpc.Conflict
	}
	if call.Method == rpc.PolicyEvent {
		if _, _, err := old.Advance(call.Event); err != nil {
			return rpc.Ack{}, rpc.Conflict
		}
	}
	// A repeated position can enrich the view with the other representation
	// but must never replace a previously acknowledged payload.
	fresh := view.position != next
	updated := *view
	if fresh {
		updated = projection{position: next}
	}
	if call.Method == rpc.PolicyEvent {
		if updated.event != (events.Policy{}) && updated.event != call.Event {
			return rpc.Ack{}, rpc.Conflict
		}
		updated.event = call.Event
	} else {
		if updated.snapshot != (rpc.Snapshot{}) && updated.snapshot != call.Snapshot {
			return rpc.Ack{}, rpc.Conflict
		}
		updated.snapshot = call.Snapshot
	}
	if updated.event.EventID != "" && updated.snapshot.Position.ProfileID != "" &&
		updated.event.Generation != updated.snapshot.Generation {
		return rpc.Ack{}, rpc.Conflict
	}
	*view = updated
	return rpc.Ack{Position: next, Applied: fresh}, nil
}
