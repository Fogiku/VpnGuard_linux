package store

import (
	"context"

	op "vpnguard/internal/core/operation"
)

// CancelPending persists cancellation only if the checkpoint and reservations
// still match the claimed operation inspected before the external read. On a
// retry it revalidates the checkpoint without appending another cancellation.
func (s *Store) CancelPending(ctx context.Context, expected op.Record) (op.Record, error) {
	if !expected.Claimed {
		return op.Record{}, op.ErrConflict
	}
	return s.advance(ctx, expected.ID, op.Cancel, op.Evidence{}, &expected)
}
