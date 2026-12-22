package linux

import (
	"context"
	"sync"
	"time"

	"vpnguard/internal/netapi"
)

type backend interface {
	observe(context.Context, Program) (bool, error)
	change(context.Context, Program, netapi.Phase) error
}

type attempt struct {
	q    netapi.Command
	done bool
}

// Executor serializes a single lab operation and its inverse. Attempt history
// is deliberately scoped to this disposable namespace, not to an installation.
// Destroy the namespace on worker loss, never adopt an existing ruleset.
type Executor struct {
	mu          sync.Mutex
	backend     backend
	program     Program
	authority   netapi.Authority
	apply, undo attempt
}

var _ netapi.Broker = (*Executor)(nil)

// Revoke fences subsequent writes, including retries, at the same lock as
// Execute. The lab owner destroys the namespace if recovery is no longer allowed.
func (e *Executor) Revoke() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.authority.Enabled = false
}

func reply(q netapi.Command, status, code string) netapi.Receipt {
	return netapi.Receipt{Kind: "broker.receipt", Version: 1, OperationID: q.OperationID, CorrelationID: q.CorrelationID, Phase: q.Phase, Epoch: q.Epoch, PlanDigest: q.PlanDigest, Status: status, Error: code}
}

func (e *Executor) Execute(ctx context.Context, q netapi.Command) (netapi.Receipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return netapi.Receipt{}, err
	}
	if err := q.Validate(); err != nil {
		return netapi.Receipt{}, err
	}
	plan := e.program.Plan(q.Phase)
	if err := plan.Check(q, e.authority, time.Now()); err != nil {
		return refused(q, err)
	}
	deadline, _ := time.Parse(time.RFC3339, q.Deadline)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	a := &e.apply
	if q.Phase == netapi.Compensate {
		if !e.apply.done {
			return refused(q, netapi.ErrConflict)
		}
		a = &e.undo
	} else if e.undo.q.Kind != "" {
		return refused(q, netapi.ErrConflict)
	}
	if a.q.Kind != "" {
		if a.q != q {
			return refused(q, netapi.ErrConflict)
		}
		return e.inspect(ctx, a)
	}
	present, err := e.backend.observe(ctx, e.program)
	if err != nil {
		return refused(q, err)
	}
	if present != (q.Phase == netapi.Compensate) {
		return refused(q, netapi.ErrConflict)
	}
	if err = ctx.Err(); err != nil {
		return netapi.Receipt{}, err
	}
	if err = plan.Check(q, e.authority, time.Now()); err != nil {
		return refused(q, err)
	}
	a.q = q
	if err = e.backend.change(ctx, e.program, q.Phase); err != nil {
		return reply(q, "unknown", "unavailable"), err
	}
	return e.inspect(ctx, a)
}

func refused(q netapi.Command, err error) (netapi.Receipt, error) {
	code := "unavailable"
	switch err {
	case netapi.ErrExpired:
		code = "timeout"
	case netapi.ErrConflict:
		code = "conflict"
	case netapi.ErrDenied:
		code = "denied"
	case netapi.ErrIncompatible:
		code = "incompatible"
	case netapi.ErrInvalid:
		code = "validation"
	}
	return reply(q, "refused", code), err
}

func (e *Executor) Inspect(ctx context.Context, id string, phase netapi.Phase) (netapi.Receipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a := &e.apply
	if phase == netapi.Compensate {
		a = &e.undo
	}
	if id == "" || a.q.OperationID != id || a.q.Phase != phase {
		return netapi.Receipt{}, netapi.ErrConflict
	}
	if phase == netapi.Apply && e.undo.q.Kind != "" {
		// Report the historical receipt without attributing the inverse to Apply.
		return reply(a.q, "executed", ""), nil
	}
	return e.inspect(ctx, a)
}

func (e *Executor) inspect(ctx context.Context, a *attempt) (netapi.Receipt, error) {
	present, err := e.backend.observe(ctx, e.program)
	if err != nil {
		return reply(a.q, "unknown", "unavailable"), err
	}
	if present != (a.q.Phase == netapi.Apply) {
		return reply(a.q, "unknown", "conflict"), netapi.ErrConflict
	}
	a.done = true
	return reply(a.q, "executed", ""), nil
}
