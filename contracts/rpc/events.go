package rpc

import (
	"regexp"

	"vpnguard/contracts/events"
)

const (
	PolicyEvent    Method = "policy.event"
	PolicySnapshot Method = "policy.snapshot"
)

// Snapshot is the probe's restricted projection. The module receives no
// configuration contents, plan bytes, or references to stored secrets.
type Snapshot struct {
	Position     events.Position
	Generation   int64
	TargetDigest string
}

// Delivery is the host-facing tagged union. Exactly one arm is required.
type Delivery struct {
	Event    *events.Policy
	Snapshot *Snapshot
}

type Ack struct {
	Position events.Position
	Applied  bool
}

var digest = regexp.MustCompile("^[0-9a-f]{64}$")

// Bind copies the delivery into a comparable frame. The request generation
// identifies the running module, independent of the policy generation.
func (d Delivery) Bind(session Request) (Invocation, error) {
	call := Invocation{Request: session}
	switch {
	case d.Event != nil && d.Snapshot == nil:
		call.Method, call.Event = PolicyEvent, *d.Event
		call.Request.OperationID, call.Request.CorrelationID = call.Event.OperationID, call.Event.CorrelationID
	case d.Snapshot != nil && d.Event == nil:
		call.Method, call.Snapshot = PolicySnapshot, *d.Snapshot
		if id := call.Snapshot.Position.EventID; id != "" {
			call.Request.OperationID, call.Request.CorrelationID = id, id
		}
	default:
		return Invocation{}, Validation
	}
	if err := call.ValidatePayload(); err != nil {
		return Invocation{}, err
	}
	return call, nil
}

func (c Invocation) Position() events.Position {
	if c.Method == PolicyEvent {
		return events.Position{ProfileID: c.Event.ProfileID, Sequence: c.Event.Sequence, EventID: c.Event.EventID}
	}
	return c.Snapshot.Position
}

func (c Invocation) ValidatePayload() error {
	if err := c.Request.Validate(); err != nil {
		return err
	}
	e, s := c.Event, c.Snapshot
	switch c.Method {
	case PolicyEvent:
		if e.Validate() != nil || s != (Snapshot{}) || e.OperationID != c.Request.OperationID || e.CorrelationID != c.Request.CorrelationID {
			return Validation
		}
	case PolicySnapshot:
		if e != (events.Policy{}) || !s.Position.Valid() || !digest.MatchString(s.TargetDigest) ||
			s.Generation < 0 || s.Generation > events.MaxCounter || (s.Generation == 0) != (s.Position.Sequence == 0) {
			return Validation
		}
		if id := s.Position.EventID; id != "" && (id != c.Request.OperationID || id != c.Request.CorrelationID) {
			return Validation
		}
	default:
		if e != (events.Policy{}) || s != (Snapshot{}) {
			return Validation
		}
		return nil
	}
	if c.Position().ProfileID != c.Request.ProfileID {
		return Denied
	}
	return nil
}
