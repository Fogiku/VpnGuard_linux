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
// belongs to a private operation directory for this disposable namespace.
type Executor struct {
	mu      sync.Mutex
	journal interface {
		save(attempt, attempt, bool) error
		Close() error
	}
	closed      bool
	backend     backend
	program     Program
	authority   netapi.Authority
	apply, undo attempt
}

var _ netapi.Broker = (*Executor)(nil)

// Revoke fences subsequent writes, including retries, at the same lock as
// Execute. The lab owner destroys the namespace if recovery is no longer allowed.
func (e *Executor) Revoke() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.authority.Enabled = false
	return e.persist()
}

func (e *Executor) persist() error {
	if e.closed {
		return netapi.ErrDenied
	}
	if e.journal != nil {
		if err := e.journal.save(e.apply, e.undo, !e.authority.Enabled); err != nil {
			e.authority.Enabled = false
			return err
		}
	}
	return nil
}

func (e *Executor) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed {
		e.closed = true
		e.authority.Enabled = false
		if e.journal != nil {
			return e.journal.Close()
		}
	}
	return nil
}

func reply(q netapi.Command, status, code string) netapi.Receipt {
	return netapi.Receipt{Kind: "broker.receipt", Version: 1, OperationID: q.OperationID, CorrelationID: q.CorrelationID, Phase: q.Phase, Epoch: q.Epoch, PlanDigest: q.PlanDigest, Status: status, Error: code}
}

func (e *Executor) Execute(ctx context.Context, q netapi.Command) (netapi.Receipt, error) {
	return e.execute(ctx, q, false)
}

// Recover can resume an interrupted attempt only with the original unexpired
// command and freshly supplied authority. Ordinary retries only read back.
func (e *Executor) Recover(ctx context.Context, q netapi.Command) (netapi.Receipt, error) {
	return e.execute(ctx, q, true)
}

func (e *Executor) execute(ctx context.Context, q netapi.Command, recovering bool) (netapi.Receipt, error) {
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
	if recovering && (e.journal == nil || a.q != q) {
		return refused(q, netapi.ErrConflict)
	}
	if a.q.Kind != "" {
		if a.q != q {
			return refused(q, netapi.ErrConflict)
		}
		if !recovering || a.done {
			return e.inspect(ctx, a)
		}
		// change itself reads back every resource before resuming the prefix.
		return e.change(ctx, a)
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
	if err = e.persist(); err != nil {
		return reply(q, "unknown", "unavailable"), err
	}
	return e.change(ctx, a)
}

func (e *Executor) change(ctx context.Context, a *attempt) (netapi.Receipt, error) {
	q := a.q
	if err := e.backend.change(ctx, e.program, q.Phase); err != nil {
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

// InspectBound authenticates the requested observation against the trusted
// local projection before reporting absence. Expired commands can still be
// inspected, but never applied or recovered after expiry.
func (e *Executor) InspectBound(ctx context.Context, q netapi.Command) (netapi.Receipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	deadline, err := time.Parse(time.RFC3339, q.Deadline)
	if err != nil || q.Validate() != nil {
		return netapi.Receipt{}, netapi.ErrInvalid
	}
	a := e.authority
	expected, err := e.program.Plan(q.Phase).Command(a.OperationID, a.CorrelationID, deadline)
	if err != nil || expected != q || q.Epoch != a.Epoch || q.Generation != a.Generation {
		return netapi.Receipt{}, netapi.ErrConflict
	}
	attempt := e.apply
	if q.Phase == netapi.Compensate {
		attempt = e.undo
	}
	if attempt.q.Kind != "" && attempt.q != q {
		return netapi.Receipt{}, netapi.ErrConflict
	}
	return e.lookup(ctx, q.OperationID, q.Phase)
}

func (e *Executor) Inspect(ctx context.Context, id string, phase netapi.Phase) (netapi.Receipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lookup(ctx, id, phase)
}

func (e *Executor) lookup(ctx context.Context, id string, phase netapi.Phase) (netapi.Receipt, error) {
	a := &e.apply
	if phase == netapi.Compensate {
		a = &e.undo
	}
	if e.closed || !e.authority.Enabled || e.authority.Peer != netapi.Owner {
		return netapi.Receipt{}, netapi.ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return netapi.Receipt{}, err
	}
	if id == "" || id != e.authority.OperationID || phase != netapi.Apply && phase != netapi.Compensate {
		return netapi.Receipt{}, netapi.ErrConflict
	}
	if a.q.Kind == "" {
		return netapi.Receipt{}, netapi.ErrNoAttempt
	}
	if a.q.OperationID != id || a.q.Phase != phase {
		return netapi.Receipt{}, netapi.ErrConflict
	}
	if phase == netapi.Apply && e.undo.q.Kind != "" {
		// Report the historical receipt without attributing the inverse to Apply.
		return reply(a.q, "executed", ""), nil
	}
	return e.inspect(ctx, a)
}

func (e *Executor) inspect(ctx context.Context, a *attempt) (netapi.Receipt, error) {
	var present bool
	var err error
	if e.program.hold && a.q.Phase == netapi.Compensate {
		check, ok := e.backend.(interface {
			verifyGuard(context.Context, Program) error
		})
		if !ok {
			return reply(a.q, "unknown", "unavailable"), netapi.ErrIncompatible
		}
		err = check.verifyGuard(ctx, e.program)
	} else {
		present, err = e.backend.observe(ctx, e.program)
	}
	if err != nil {
		return reply(a.q, "unknown", "unavailable"), err
	}
	if present != (a.q.Phase == netapi.Apply) {
		return reply(a.q, "unknown", "conflict"), netapi.ErrConflict
	}
	if !a.done {
		a.done = true
		if err := e.persist(); err != nil {
			a.done = false
			return reply(a.q, "unknown", "unavailable"), err
		}
	}
	return reply(a.q, "executed", ""), nil
}
