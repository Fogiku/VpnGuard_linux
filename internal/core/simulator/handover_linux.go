package simulator

import (
	"context"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
)

// TransferEpoch fences the previous owner without discarding the last receipt.
func (s Pool) TransferEpoch(ctx context.Context, change pilot.Transfer) error {
	v := change.Before
	_, err := s.update(ctx, false, func(r *Receipt) error {
		if r.Scope != v.Scope || r.Owner != pilot.Writer || v.Owner != r.Owner ||
			r.Epoch != v.Epoch || change.NextEpoch <= r.Epoch || r.Actual != v.Actual || r.Partial {
			return op.ErrConflict
		}
		now := time.Now()
		if v.Recorded.IsZero() || now.Before(v.Recorded) || !now.Before(v.Expires) {
			return op.ErrExpired
		}
		if r.effect() != v.Receipt || r.Generation != 0 && !r.Sealed {
			return op.ErrConflict
		}
		r.Epoch = change.NextEpoch
		return nil
	})
	return err
}
