// Package recovery gates startup on fresh, independently verified observations.
// It never dispatches an apply command or admits a new operation.
package recovery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"vpnguard/internal/core/kernel/services"
	op "vpnguard/internal/core/operation"
)

const ServiceID = "policy.recovery"

var ErrPending = errors.New("policy recovery incomplete")

// ErrNeedsCancel requests one conditional cancellation and a fresh probe.
// Only the reader that verified an owned partial effect may request this.
// The first observation cannot be used to resolve the changed checkpoint.
var ErrNeedsCancel = errors.New("partial effect requires durable cancellation")

type Journal interface {
	Pending(context.Context, string) ([]string, error)
	Get(context.Context, string) (op.Record, error)
	CheckRecovery(context.Context, op.Record) error
	CancelPending(context.Context, op.Record) (op.Record, error)
	ResolvePending(context.Context, op.Record, op.Evidence) (op.Record, error)
}

// Probe deliberately omits expected digests and the candidate. A reader must
// independently observe the named resources and establish a writer fence.
type Probe struct {
	ID, Scope         string
	Generation, Epoch int64
	Resources         []string
}
type Reader func(context.Context, Probe) (op.Evidence, error)

type Summary struct{ Checked, Committed, Compensated, Unresolved, ReadErrors int }

// Service is required. All admission/dispatch services must depend on it.
// The caller owns the journal, the reader and their lifecycle dependencies.
func Service(j Journal, read Reader, requires ...services.Dependency) services.Service {
	return services.Service{ID: ServiceID, Version: 1, Requires: slices.Clone(requires),
		Start: func(ctx context.Context) error {
			summary, err := Recover(ctx, j, read)
			if err != nil {
				return fmt.Errorf("checked %d, unresolved %d, reader errors %d: %w", summary.Checked, summary.Unresolved, summary.ReadErrors, err)
			}
			return nil
		},
		Stop: func(context.Context) error { return nil }}
}

// Recover runs before admissions open, with a single recovery owner. It does
// not hold a database transaction while waiting for the external reader.
// An unknown result keeps its reservations but does not starve other scopes.
func Recover(ctx context.Context, j Journal, read Reader) (Summary, error) {
	var s Summary
	if j == nil || read == nil {
		return s, op.ErrInvalid
	}
	after := ""
	for {
		if err := ctx.Err(); err != nil {
			return s, err
		}
		ids, err := j.Pending(ctx, after)
		if err != nil {
			return s, err
		}
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return s, err
			}
			if id <= after {
				return s, op.ErrInvalid
			}
			after = id
			r, err := j.Get(ctx, id)
			if err != nil {
				return s, err
			}
			if r.ID != id || r.Terminal() {
				return s, op.ErrConflict
			}
			probe := func() (op.Evidence, error) {
				return read(ctx, Probe{r.ID, r.Request.Scope, r.Plan.Generation, r.Plan.Epoch, slices.Clone(r.Plan.Resources)})
			}
			start := time.Now().UTC()
			fact, readErr := probe()
			if readErr == ErrNeedsCancel && r.Claimed && !r.Cancelled {
				r, err = j.CancelPending(ctx, r)
				if err != nil {
					return s, err
				}
				start = time.Now().UTC()
				fact, readErr = probe()
			}
			if err := ctx.Err(); err != nil {
				return s, err
			}
			if readErr != nil {
				s.ReadErrors++
				fact = op.Evidence{}
			} else if fact.Recorded.Before(start) {
				// Reject cached results, even if they have not reached their TTL.
				fact = op.Evidence{}
			}
			next, err := resolveProbe(ctx, j, r, fact)
			if err != nil {
				return s, err
			}
			s.Checked++
			switch next.Phase {
			case op.Committed:
				s.Committed++
			case op.Compensated:
				s.Compensated++
			case op.Recovery:
				s.Unresolved++
			default:
				return s, op.ErrInvalid
			}
		}
	}
	if s.Unresolved != 0 {
		return s, ErrPending
	}
	// Catch new rows inserted behind the cursor by a misordered writer.
	ids, err := j.Pending(ctx, "")
	if err != nil {
		return s, err
	}
	if len(ids) != 0 {
		return s, ErrPending
	}
	return s, ctx.Err()
}

// No other journal owner may be probing this checkpoint during startup.
// Keep reservations on an inconclusive read. After the first such transition
// a read-only check is enough, even across repeated process restarts.
func resolveProbe(ctx context.Context, j Journal, r op.Record, fact op.Evidence) (op.Record, error) {
	if fact != (op.Evidence{}) {
		next, err := j.ResolvePending(ctx, r, fact)
		if !errors.Is(err, op.ErrExpired) {
			return next, err
		}
		// Expired at the final precommit check. Publish no facts and
		// continue resolving the other profiles in this startup pass.
	}
	if r.Phase == op.Recovery {
		return r, j.CheckRecovery(ctx, r)
	}
	return j.ResolvePending(ctx, r, op.Evidence{})
}
