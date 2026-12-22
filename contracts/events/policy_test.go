package events

import (
	"errors"
	"testing"
)

func TestPosition(t *testing.T) {
	e := Policy{1, "policy.committed", "event", "core.policy", "home", "op", 3, 1, 1, "2026-01-01T00:00:00Z", "root", "cause", "restricted"}
	p := Position{ProfileID: "home"}
	n, apply, err := p.Advance(e)
	if err != nil || !apply {
		t.Fatal(n, apply, err)
	}
	if got, apply, err := n.Advance(e); got != n || apply || err != nil {
		t.Fatal(got, apply, err)
	}
	for _, change := range []func(*Policy){
		func(x *Policy) { x.ProfileID = "office" }, func(x *Policy) { x.Generation = MaxCounter + 1 },
		func(x *Policy) { x.Timestamp = "2026-01-01T00:00:00.01Z" }, func(x *Policy) { x.Classification = "public" },
		func(x *Policy) { x.OperationID = "a:b" }, func(x *Policy) { x.SchemaVersion = 2 }, func(x *Policy) { x.Revision = 0 },
	} {
		x := e
		change(&x)
		if _, ok, err := p.Advance(x); ok || !errors.Is(err, ErrInvalid) {
			t.Fatal(x, err)
		}
	}
	e.EventID = "other"
	if _, ok, err := n.Advance(e); ok || !errors.Is(err, ErrGap) {
		t.Fatal(err)
	}
	e.Sequence, e.Revision = 3, 3
	if _, ok, err := n.Advance(e); ok || !errors.Is(err, ErrGap) {
		t.Fatal(err)
	}
}
