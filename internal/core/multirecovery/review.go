package multirecovery

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
)

// Issue reports the first failed check, without exposing request tokens,
// credentials or raw values returned by an untrusted resource.
type Issue struct {
	Resource string
	Reason   Reason
}

type Reason string

const (
	RejectedFence    Reason = "fence_rejected"
	Stale            Reason = "stale_observation"
	Incomplete       Reason = "incomplete_group"
	WrongOperation   Reason = "operation_mismatch"
	WrongOwner       Reason = "owner_or_epoch_mismatch"
	Unfenced         Reason = "grant_not_sealed"
	WrongPreimage    Reason = "preimage_mismatch"
	WrongTarget      Reason = "target_mismatch"
	InvalidStep      Reason = "invalid_step"
	OutOfOrder       Reason = "out_of_order"
	MissingAuthority Reason = "missing_claim_or_cancel"
	Diverged         Reason = "unexpected_value"
	Changed          Reason = "checkpoint_or_receipts_changed"
)

func (e *Issue) Error() string {
	if e.Resource == "" {
		return string(e.Reason)
	}
	return e.Resource + ": " + string(e.Reason)
}

func (e *Issue) Unwrap() error { return op.ErrConflict }

type Action string

const (
	ConfirmPrevious Action = "confirm_previous"
	ConfirmTarget   Action = "confirm_target"
	RequestCancel   Action = "request_cancel"
	ResumeUndo      Action = "resume_undo"
)

// Decision is the public summary a trusted control plane may present for
// review. ResumeUndo is advisory: cancellation is already durable and only
// the normal recovery worker may continue undoing the verified prefix.
type Decision struct {
	ID, Scope         string
	Epoch, Generation int64
	Updated, Deadline time.Time
	Applied, Total    int
	Action            Action
}

// Review is short-lived and process-local. Neither a deserialized Decision
// nor the review itself authorizes a transition.
type Review struct {
	decision Decision
	pin      string
	expires  time.Time
}

// Decision returns a copy. Editing or serializing it cannot select a
// different action on the original review.
func (v Review) Decision() Decision { return v.decision }

// Review fences outstanding grants but never dispatches, undoes a write,
// changes a checkpoint or releases a reservation. The caller must own
// recovery exclusively. An error leaves no actionable proposal.
func (rd Reader) Review(ctx context.Context, id string) (Review, error) {
	v, _, _, err := rd.inspect(ctx, id)
	return v, err
}

func (rd Reader) inspect(ctx context.Context, id string) (Review, op.Record, op.Evidence, error) {
	var empty Review
	var zero op.Evidence
	if rd.Journal == nil || rd.Executor == nil || id == "" {
		return empty, op.Record{}, zero, op.ErrInvalid
	}
	r, err := rd.Journal.Get(ctx, id)
	if err != nil {
		return empty, r, zero, err
	}
	if r.ID != id || r.Request.Scope != rd.Scope || r.Plan.Epoch != rd.Epoch || r.Phase != op.Recovery || r.Cancelled && !r.Claimed {
		return empty, r, zero, op.ErrConflict
	}
	old, target, err := decode(r)
	if err != nil {
		return empty, r, zero, err
	}
	p := recovery.Probe{ID: id, Scope: rd.Scope, Epoch: rd.Epoch, Generation: r.Plan.Generation, Resources: slices.Clone(r.Plan.Resources)}
	start := time.Now()
	v, err := rd.Executor.Seal(ctx, p)
	if errors.Is(err, op.ErrConflict) {
		return empty, r, zero, &Issue{Reason: RejectedFence}
	}
	if err != nil {
		return empty, r, zero, err
	}
	actual, n, err := verify(v, start, r, old, target)
	if err != nil {
		return empty, r, zero, err
	}
	current, err := rd.Journal.Get(ctx, id)
	if err != nil {
		return empty, r, zero, err
	}
	if !reflect.DeepEqual(current, r) {
		return empty, r, zero, &Issue{Reason: Changed}
	}
	if !time.Now().Before(v.Expires) {
		return empty, r, zero, &Issue{Reason: Stale}
	}
	d := Decision{ID: id, Scope: p.Scope, Epoch: p.Epoch, Generation: p.Generation, Updated: r.Updated, Deadline: r.Request.Deadline, Applied: n, Total: len(old)}
	switch {
	case n == 0:
		d.Action = ConfirmPrevious
	case r.Cancelled:
		d.Action = ResumeUndo
	case n == len(old) && time.Now().Before(r.Request.Deadline):
		d.Action = ConfirmTarget
	default:
		// In particular, a fully applied but expired command can never
		// be committed. A fresh explicit cancellation is still possible.
		d.Action = RequestCancel
	}
	data, err := json.Marshal([]any{r, v.Receipts, v.RecoveryTerm})
	if err != nil {
		return empty, r, zero, err
	}
	return Review{decision: d, pin: op.Digest(data), expires: v.Expires}, r, evidence(r, v, actual), nil
}

// Resolve requires the trusted host to authorize the precise reviewed
// decision. Always re-read the entire group and compare the durable record.
// RequestCancel persists intent only. It never grants a compensating write.
// After a crash reload the checkpoint; an old review cannot be replayed.
func (rd Reader) Resolve(ctx context.Context, prior Review, authorize func(context.Context, Decision) error) (op.Phase, error) {
	if authorize == nil || prior.pin == "" || prior.decision.Action == ResumeUndo {
		return "", op.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !time.Now().Before(prior.expires) {
		return "", op.ErrExpired
	}
	if prior.decision.Scope != rd.Scope || prior.decision.Epoch != rd.Epoch {
		return "", op.ErrConflict
	}
	// The human decision and policy check can take arbitrarily long.
	// Do not consume a read obtained before either of them.
	if err := authorize(ctx, prior.decision); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !time.Now().Before(prior.expires) {
		return "", op.ErrExpired
	}
	fresh, r, fact, err := rd.inspect(ctx, prior.decision.ID)
	if err != nil {
		return "", err
	}
	if fresh.decision != prior.decision || fresh.pin != prior.pin {
		return "", &Issue{Reason: Changed}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := time.Now()
	if !now.Before(prior.expires) || !now.Before(fresh.expires) || fresh.decision.Action == ConfirmTarget && !now.Before(r.Request.Deadline) {
		return "", op.ErrExpired
	}
	// Include time queued for the SQLite writer in the evidence lifetime.
	until := prior.expires
	if fresh.expires.Before(until) {
		until = fresh.expires
	}
	if fresh.decision.Action == ConfirmTarget && r.Request.Deadline.Before(until) {
		until = r.Request.Deadline
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	var next op.Record
	switch fresh.decision.Action {
	case RequestCancel:
		next, err = rd.Journal.CancelPending(ctx, r)
	case ConfirmPrevious, ConfirmTarget:
		next, err = rd.Journal.ResolvePending(ctx, r, fact)
	default:
		return "", op.ErrInvalid
	}
	if err != nil {
		return "", err
	}
	if next.Phase == op.Recovery {
		return next.Phase, recovery.ErrPending
	}
	return next.Phase, nil
}
