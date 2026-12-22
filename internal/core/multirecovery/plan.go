// Package multirecovery rehearses recovery of one ordered group of pool
// limits. It has no dispatch interface. A single owner must exclude admission
// and other recovery workers until recovery.Recover has completed.
package multirecovery

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"

	op "vpnguard/internal/core/operation"
)

const Writer = "limits.executor"

// Limit is one independently owned simulator resource. Names are global
// reservation keys, in the same lexical order used by operation.New.
type Limit struct {
	Name     string
	Parallel uint16
}

type image struct {
	Schema string
	Scope  string
	Limits []Limit
}

func encode(scope string, limits []Limit) []byte {
	b, _ := json.Marshal(image{"limits/v1", scope, limits})
	return b
}

// Plan binds the complete preimage and target to the same ordered set.
// Only changed limits participate in this rehearsal.
func Plan(scope string, generation, epoch int64, before, target []Limit) (op.Plan, error) {
	if len(before) < 2 || len(before) > 32 || len(before) != len(target) ||
		generation <= 0 || generation == math.MaxInt64 || epoch <= 0 {
		return op.Plan{}, op.ErrInvalid
	}
	names := make([]string, len(before))
	for i, old := range before {
		next := target[i]
		if !(op.Key{Actor: Writer, Scope: scope, Token: old.Name}).Valid() ||
			old.Name != next.Name || i > 0 && old.Name <= names[i-1] ||
			old.Parallel < 1 || old.Parallel > 64 || next.Parallel < 1 || next.Parallel > 64 || old == next {
			return op.Plan{}, op.ErrInvalid
		}
		names[i] = old.Name
	}
	return op.Plan{Generation: generation, Epoch: epoch, Resources: names, Previous: encode(scope, before), Target: encode(scope, target)}, nil
}

func decode(r op.Record) ([]Limit, []Limit, error) {
	var old, next image
	p := r.Plan
	if json.Unmarshal(p.Previous, &old) != nil || json.Unmarshal(p.Target, &next) != nil {
		return nil, nil, op.ErrInvalid
	}
	want, err := Plan(r.Request.Scope, p.Generation, p.Epoch, old.Limits, next.Limits)
	if err != nil || !bytes.Equal(want.Previous, p.Previous) || !bytes.Equal(want.Target, p.Target) ||
		!bytes.Equal(r.Request.Candidate, p.Target) || !slices.Equal(want.Resources, p.Resources) {
		return nil, nil, op.ErrInvalid
	}
	return old.Limits, next.Limits, nil
}
