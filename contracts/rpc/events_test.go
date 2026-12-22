package rpc

import (
	"bytes"
	"strings"
	"testing"

	"vpnguard/contracts/events"
)

func TestPolicyFrameAndAcknowledgment(t *testing.T) {
	r := request()
	id := strings.Repeat("x", 64)
	r.ModuleID, r.ProfileID = id, id
	e := events.Policy{SchemaVersion: 1, Kind: "policy.committed", Producer: "core.policy",
		ProfileID: r.ProfileID, EventID: id, Revision: events.MaxCounter, Sequence: events.MaxCounter, Generation: events.MaxCounter,
		OperationID: id, CorrelationID: id, CausationID: id, Timestamp: "2026-01-01T00:00:00Z", Classification: "restricted"}
	call, err := (Delivery{Event: &e}).Bind(r)
	if err != nil {
		t.Fatal(err)
	}
	e.EventID = "mutated"
	if call.Position().EventID != id || call.Request.Generation != r.Generation {
		t.Fatal("request aliased caller state")
	}
	reply := Receipt{Call: call, Version: "1.0.0", Ack: Ack{Position: call.Position(), Applied: true}}
	var buffer bytes.Buffer
	if err := WriteFrame(&buffer, reply); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFrame[Receipt](&buffer); err != nil || got != reply || got.Validate(call, reply.Version) != nil {
		t.Fatal(got, err)
	}
	for _, edit := range []func(*Receipt){
		func(x *Receipt) { x.Ack.Position.ProfileID = "other" },
		func(x *Receipt) { x.Ack.Position.EventID = "other" },
		func(x *Receipt) { x.Ack.Position.Sequence-- },
		func(x *Receipt) { x.Error = Conflict },
		func(x *Receipt) { x.Ready.Generation = 1 },
		func(x *Receipt) { x.Call.Event.CorrelationID = "other" },
	} {
		x := reply
		edit(&x)
		if x.Validate(call, reply.Version) == nil {
			t.Fatal("bad confirmation accepted")
		}
	}
	s := Snapshot{Position: events.Position{ProfileID: id}, TargetDigest: strings.Repeat("0", 64)}
	if _, err := (Delivery{Snapshot: &s}).Bind(r); err != nil {
		t.Fatal(err)
	}
	for _, d := range []Delivery{{}, {Event: &e, Snapshot: &s}, {Snapshot: &Snapshot{Position: s.Position, TargetDigest: "bad"}}} {
		if _, err := d.Bind(r); err != Validation {
			t.Fatal(err)
		}
	}
}
