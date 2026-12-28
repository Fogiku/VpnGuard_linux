package moduleipc

import (
	"context"
	"strings"
	"testing"

	"vpnguard/contracts/events"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

func TestSignedProbePolicyProjection(t *testing.T) {
	ctx := t.Context()
	p := probe(t, manifest.PolicyObserve)
	r := request()
	e := events.Policy{SchemaVersion: 1, Kind: "policy.committed", Producer: "core.policy",
		ProfileID: r.ProfileID, EventID: "event-1", Revision: 1, Sequence: 1, Generation: 11,
		OperationID: "apply", CorrelationID: "trace", CausationID: "command",
		Timestamp: "2026-01-01T00:00:00Z", Classification: "restricted"}
	event := rpc.Delivery{Event: &e}
	if _, err := p.Deliver(ctx, event); err != rpc.Unavailable {
		t.Fatal(err)
	}
	_, err := p.Start(ctx, r)
	must(t, err)
	deliver := func(d rpc.Delivery, applied bool, want error) {
		t.Helper()
		got, err := p.Deliver(ctx, d)
		if err != want || got.Applied != applied {
			t.Fatalf("got %+v %v, want applied=%v, err=%v", got, err, applied, want)
		}
		if err == nil {
			call, err := d.Bind(r)
			must(t, err)
			if got.Position != call.Position() {
				t.Fatal(got)
			}
		} else if got != (rpc.Ack{}) {
			t.Fatalf("acknowledged rejected payload: %+v", got)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Deliver(canceled, event); err != rpc.Canceled {
		t.Fatal(err)
	}
	e.ProfileID = "office"
	deliver(event, false, rpc.Denied)
	e.ProfileID = r.ProfileID
	deliver(event, true, nil)
	deliver(event, false, nil)
	e.OperationID = "different"
	deliver(event, false, rpc.Conflict)
	e.OperationID = "apply"
	e.EventID, e.Sequence, e.Revision, e.Generation = "event-4", 4, 4, 14
	deliver(event, false, rpc.Conflict)
	s := rpc.Snapshot{Position: events.Position{ProfileID: r.ProfileID, Sequence: 3, EventID: "event-3"},
		Generation: 13, TargetDigest: strings.Repeat("a", 64)}
	snapshot := rpc.Delivery{Snapshot: &s}
	deliver(snapshot, true, nil)
	deliver(snapshot, false, nil)
	s.TargetDigest = strings.Repeat("b", 64)
	deliver(snapshot, false, rpc.Conflict)
	s.TargetDigest = strings.Repeat("a", 64)
	deliver(event, true, nil)
	deliver(snapshot, false, rpc.Conflict)
	must(t, p.Stop(ctx, r))
	// The replacement instance has no in-memory state. Restore a snapshot
	// at the known cut, then consume the next event.
	_, err = p.Start(ctx, r)
	must(t, err)
	deliver(event, false, rpc.Conflict)
	deliver(snapshot, true, nil)
	deliver(event, true, nil)
	must(t, p.Stop(ctx, r))
}

func TestSignedProbeWithoutPolicyGrant(t *testing.T) {
	p := probe(t)
	_, err := p.Start(t.Context(), request())
	must(t, err)
	if _, err = p.Deliver(t.Context(), rpc.Delivery{}); err != rpc.Denied {
		t.Fatal(err)
	}
	must(t, p.Stop(t.Context(), request()))
}

func TestLostTaskControlRejectsDelivery(t *testing.T) {
	p := probe(t, manifest.PolicyObserve)
	_, err := p.Start(t.Context(), request())
	must(t, err)
	// Model an unavailable delegation after a working handshake. The
	// delegated test repeats the exchange with an actual numeric increase.
	checkTaskLossDuringDelivery(t, p, func() {
		p.isolation = Isolation{RequireCgroup: true, MaxTasks: 32}
	})
}

func checkTaskLossDuringDelivery(t *testing.T, p *Process, lose func()) {
	t.Helper()
	ctx := t.Context()
	s := rpc.Snapshot{Position: events.Position{ProfileID: "home", Sequence: 3, EventID: "event-3"},
		Generation: 13, TargetDigest: strings.Repeat("a", 64)}
	snapshot := rpc.Delivery{Snapshot: &s}
	ack, err := p.Deliver(ctx, snapshot)
	must(t, err)
	if !ack.Applied || ack.Position != s.Position {
		t.Fatal("snapshot not applied", ack)
	}
	child := p.child
	lose()
	// Even a duplicate snapshot must not get a receipt from an instance
	// whose isolation has been lost.
	ack, err = p.Deliver(ctx, snapshot)
	if err != rpc.Unavailable || ack != (rpc.Ack{}) || p.child != nil || child.cmd.ProcessState == nil {
		t.Fatalf("isolation drift during delivery: %+v %v", ack, err)
	}
}
