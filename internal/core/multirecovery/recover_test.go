package multirecovery

import (
	"fmt"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

// Exhaust every legal position of both the forward and rollback cursors
// for every supported group size, including a fully reverted group.
func TestMultiRecoveryPrefixes(t *testing.T) {
	start := time.Now()
	for n := 2; n <= 32; n++ {
		before, target := make([]Limit, n), make([]Limit, n)
		for i := range n {
			name := fmt.Sprintf("pool-%02d", i)
			before[i], target[i] = Limit{name, 1}, Limit{name, 2}
		}
		plan, err := Plan("home", 2, 7, before, target)
		if err != nil {
			t.Fatal(err)
		}
		r := op.Record{ID: "op", Plan: plan, Request: op.Request{Key: op.Key{Scope: "home"}, Candidate: plan.Target}, Claimed: true}
		if _, _, err := decode(r); err != nil {
			t.Fatal(err)
		}
		v := Snapshot{Receipts: make([]Receipt, n), Recorded: time.Now(), Expires: start.Add(time.Minute)}
		for forward := 0; forward <= n; forward++ {
			for left := forward; left >= 0; left-- {
				r.Cancelled = left < forward
				for i := range n {
					e := Receipt{ID: "op", Name: before[i].Name, Scope: "home", Owner: Writer, Epoch: 7, Generation: 2, Before: 1, Sealed: true}
					switch {
					case i < left:
						e.Step, e.Target, e.Actual = Applied, 2, 2
					case i < forward:
						e.Step, e.Target, e.Actual = Undone, 2, 1
					default:
						e.Step, e.Actual = Untouched, 1
					}
					v.Receipts[i] = e
				}
				_, seen, err := verify(v, start, r, before, target)
				if err != nil || seen != left {
					t.Fatal(n, forward, left, seen, err)
				}
				v.Receipts[n-1].Sealed = false
				if _, _, err := verify(v, start, r, before, target); err == nil {
					t.Fatal("accepted unfenced suffix", n, forward, left)
				}
			}
		}
	}
}

func TestMultiRecoveryPlanRejectsAmbiguousInputs(t *testing.T) {
	old := []Limit{{"a", 1}, {"b", 2}}
	next := []Limit{{"a", 2}, {"b", 3}}
	for _, bad := range [][]Limit{old[:1], old, {{"a", 2}, {"a", 3}}, {{"b", 2}, {"a", 3}}, {{"a", 0}, {"b", 3}}, {{"a", 65}, {"b", 3}}} {
		if _, err := Plan("home", 1, 7, old, bad); err == nil {
			t.Fatal(bad)
		}
	}
	p, err := Plan("home", 1, 7, old, next)
	if err != nil {
		t.Fatal(err)
	}
	r := op.Record{Plan: p, Request: op.Request{Key: op.Key{Scope: "home"}, Candidate: p.Target}}
	r.Plan.Resources[1] = "different"
	if _, _, err := decode(r); err == nil {
		t.Fatal("reservation mismatch")
	}
	r.Plan.Resources[1] = "b"
	r.Plan.Previous = append(r.Plan.Previous, ' ')
	if _, _, err := decode(r); err == nil {
		t.Fatal("noncanonical checkpoint")
	}
}
