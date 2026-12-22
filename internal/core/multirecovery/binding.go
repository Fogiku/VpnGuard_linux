package multirecovery

import op "vpnguard/internal/core/operation"

// Binding identifies one limit in an immutable canonical group plan. No
// observed value, execution step or authority to write follows from the plan.
func Binding(r op.Record, name string) (Receipt, error) {
	before, target, err := decode(r)
	if err != nil {
		return Receipt{}, err
	}
	for i, limit := range before {
		if limit.Name == name && r.ID != "" {
			return Receipt{Name: name, Scope: r.Request.Scope, Owner: Writer, ID: r.ID,
				Epoch: r.Plan.Epoch, Generation: r.Plan.Generation, Before: limit.Parallel, Target: target[i].Parallel}, nil
		}
	}
	return Receipt{}, op.ErrInvalid
}
