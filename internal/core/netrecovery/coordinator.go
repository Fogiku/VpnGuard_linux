// Package netrecovery coordinates one network resource group under an exclusive
// local writer lease. The host owns the lease and independently stages both
// plans, including their original read-back projections, on the executor.
// There is no network listener, command interpreter or implicit retry here.
package netrecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/netapi"
)

type Journal interface {
	Admit(context.Context, op.Request, op.Plan) (op.Record, bool, error)
	Get(context.Context, string) (op.Record, error)
	Advance(context.Context, string, op.Action, op.Evidence) (op.Record, error)
	CancelPending(context.Context, op.Record) (op.Record, error)
	ResolvePending(context.Context, op.Record, op.Evidence) (op.Record, error)
}

// Group is a single dependency-ordered set, never parallel per-route RPCs.
// The executor validates the exact prefix and reverses the order on rollback.
type Group struct {
	Apply, Undo netapi.Command
}

type intent struct {
	Kind             string
	Group            Group
	Previous, Target string
	Resources        []string
}

// Admit records immutable command templates and the exact operation plan.
// The operation ID is allocated by SQLite, never selected by the peer.
// Request.Candidate is reserved here for the encoded network intent.
// The trusted catalog supplies stable reservation names for overlapping
// objects across scopes, not just a digest of the complete set.
func Admit(ctx context.Context, j Journal, q op.Request, p op.Plan, apply, undo netapi.Plan, correlation string, undoUntil time.Time) (op.Record, bool, error) {
	if j == nil || len(q.Candidate) != 0 || undoUntil.Before(q.Deadline) {
		return op.Record{}, false, op.ErrInvalid
	}
	a, err := apply.Command("pending", correlation, q.Deadline)
	if err != nil {
		return op.Record{}, false, err
	}
	u, err := undo.Command("pending", correlation, undoUntil)
	if err != nil {
		return op.Record{}, false, err
	}
	g := Group{a, u}
	p.Resources = slices.Clone(p.Resources)
	slices.Sort(p.Resources)
	data, err := encode(g, p, q.Deadline)
	if err != nil {
		return op.Record{}, false, err
	}
	q.Candidate = data
	return j.Admit(ctx, q, p)
}

func encode(g Group, p op.Plan, d time.Time) ([]byte, error) {
	a, u := g.Apply, g.Undo
	deadline, err := time.Parse(time.RFC3339, u.Deadline)
	if err != nil || deadline.Before(d) || d.Nanosecond() != 0 || a.Deadline != d.UTC().Format(time.RFC3339) ||
		a.Validate() != nil || u.Validate() != nil || a.OperationID != "pending" || u.OperationID != "pending" ||
		a.CorrelationID != u.CorrelationID || a.Phase != netapi.Apply || u.Phase != netapi.Compensate ||
		a.ResourceSetDigest != u.ResourceSetDigest || a.PlanDigest == u.PlanDigest ||
		a.Epoch != u.Epoch || a.Generation != u.Generation || int64(a.Epoch) != p.Epoch || int64(a.Generation) != p.Generation {
		return nil, op.ErrInvalid
	}
	return json.Marshal(intent{"core.network.v1", g, op.Digest(p.Previous), op.Digest(p.Target), p.Resources})
}

// Commands also works after a restart. A changed plan or mismatched
// reservation list cannot silently rebind an old idempotency key.
func Commands(r op.Record) (Group, error) {
	var i intent
	if json.Unmarshal(r.Request.Candidate, &i) != nil {
		return Group{}, op.ErrInvalid
	}
	g := i.Group
	data, err := encode(g, r.Plan, r.Request.Deadline)
	if err != nil || !bytes.Equal(data, r.Request.Candidate) {
		return Group{}, op.ErrConflict
	}
	g.Apply.OperationID, g.Undo.OperationID = r.ID, r.ID
	if g.Apply.Validate() != nil || g.Undo.Validate() != nil {
		return Group{}, op.ErrInvalid
	}
	return g, nil
}

// Verify must read the actual, authorized group from an independent source.
// Its digest covers the whole group. Never derive it from a receipt. A
// verified intermediate digest is allowed only for a known owned prefix.
type Coordinator struct {
	Journal Journal
	Broker  netapi.Broker
	Verify  recovery.Reader
}

type resumer interface {
	Recover(context.Context, netapi.Command) (netapi.Receipt, error)
}

type status uint8

const (
	absent status = iota
	incomplete
	executed
)

// A missing attempt is a positive, authenticated assertion. Never infer
// absence from a timeout, a mismatched reply or an unreadable journal.
func (c Coordinator) inspect(ctx context.Context, q netapi.Command) (status, error) {
	r, err := c.Broker.Inspect(ctx, q.OperationID, q.Phase)
	if err == netapi.ErrNoAttempt && r == (netapi.Receipt{}) {
		return absent, nil
	}
	if r.Validate(q) != nil {
		return 0, errors.Join(recovery.ErrPending, err, netapi.ErrConflict)
	}
	if err == nil && r.Status == "executed" {
		return executed, nil
	}
	if r.Status == "unknown" && (r.Error == "conflict" || r.Error == "unavailable") && errors.Is(err, netapi.ErrConflict) && !errors.Is(err, netapi.ErrTransport) {
		return incomplete, nil
	}
	return 0, errors.Join(recovery.ErrPending, err)
}

func (c Coordinator) observe(ctx context.Context, r op.Record) (op.Evidence, error) {
	start := time.Now()
	f, err := c.Verify(ctx, recovery.Probe{ID: r.ID, Scope: r.Request.Scope, Generation: r.Plan.Generation, Epoch: r.Plan.Epoch, Resources: slices.Clone(r.Plan.Resources)})
	if err != nil {
		return op.Evidence{}, err
	}
	now := time.Now()
	if f.ID != r.ID || f.Epoch != r.Plan.Epoch || f.Generation != r.Plan.Generation || !f.Fenced || !f.Verified ||
		f.Recorded.Before(start) || !f.Recorded.After(r.Updated) || f.Recorded.After(now) || !now.Before(f.Expires) || len(f.Digest) != 64 {
		return op.Evidence{}, op.ErrConflict
	}
	return f, nil
}

// Dispatch grants a single initial Apply, only after durable Claim. If the
// process crashes after Claim the only permitted entry point is Resume.
func (c Coordinator) Dispatch(ctx context.Context, id string) (op.Record, error) {
	return c.run(ctx, id, true, false)
}

// Resume reads both journals and checks OS ownership again before every
// repair. A recovered operation never initiates a fresh forward attempt.
// Cancel is durable before dispatching the inverse or resuming it.
func (c Coordinator) Resume(ctx context.Context, id string, cancel bool) (op.Record, error) {
	return c.run(ctx, id, false, cancel)
}

func (c Coordinator) run(ctx context.Context, id string, initial, cancel bool) (op.Record, error) {
	if c.Journal == nil || c.Broker == nil || c.Verify == nil {
		return op.Record{}, op.ErrInvalid
	}
	r, err := c.Journal.Get(ctx, id)
	if err != nil {
		return op.Record{}, err
	}
	g, err := Commands(r)
	if err != nil || r.Terminal() {
		return r, err
	}
	if initial {
		r, err = c.Journal.Advance(ctx, id, op.Claim, op.Evidence{})
		if err != nil {
			return op.Record{}, err
		}
	} else if r.Claimed && (cancel || !time.Now().Before(r.Request.Deadline)) && !r.Cancelled {
		r, err = c.Journal.CancelPending(ctx, r)
		if err != nil {
			return op.Record{}, err
		}
	}
	a, err := c.inspect(ctx, g.Apply)
	if err != nil {
		return r, err
	}
	u, err := c.inspect(ctx, g.Undo)
	if err != nil {
		return r, err
	}
	fact, err := c.observe(ctx, r)
	if err != nil {
		return r, err
	}
	previous, target := op.Digest(r.Plan.Previous), op.Digest(r.Plan.Target)
	switch {
	case initial:
		if a != absent || u != absent || fact.Digest != previous {
			return r, op.ErrConflict
		}
		return c.write(ctx, r, g.Apply, fact, false)
	case !r.Claimed:
		// A stale Core copy may predate a dispatch. Even an unclaimed
		// checkpoint requires an empty executor journal and a verified baseline.
		if a != absent || u != absent {
			return r, op.ErrConflict
		}
		return c.finish(ctx, r, fact, previous)
	case u != absent:
		if !r.Cancelled || a != executed {
			return r, op.ErrConflict
		}
		if u == incomplete {
			return c.write(ctx, r, g.Undo, fact, true)
		}
		return c.finish(ctx, r, fact, previous)
	case a == absent:
		// The host fence rules out a delayed write from the old session.
		return c.finish(ctx, r, fact, previous)
	case a == incomplete:
		// Never finish applying a cancelled group to make it reversible.
		if r.Cancelled {
			return r, recovery.ErrPending
		}
		return c.write(ctx, r, g.Apply, fact, true)
	case r.Cancelled:
		if fact.Digest != target {
			return r, recovery.ErrPending
		}
		return c.write(ctx, r, g.Undo, fact, false)
	default:
		return c.finish(ctx, r, fact, target)
	}
}

func (c Coordinator) write(ctx context.Context, r op.Record, q netapi.Command, fact op.Evidence, resume bool) (op.Record, error) {
	current, err := c.Journal.Get(ctx, r.ID)
	if err != nil {
		return r, err
	}
	if !reflect.DeepEqual(current, r) {
		return r, op.ErrConflict
	}
	deadline, _ := time.Parse(time.RFC3339, q.Deadline)
	if fact.Expires.Before(deadline) {
		deadline = fact.Expires
	}
	if !time.Now().Before(deadline) {
		return r, op.ErrExpired
	}
	call, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	send := c.Broker.Execute
	if resume {
		b, ok := c.Broker.(resumer)
		if !ok {
			return r, netapi.ErrIncompatible
		}
		send = b.Recover
	}
	receipt, err := send(call, q)
	if err != nil || receipt.Validate(q) != nil || receipt.Status != "executed" {
		return r, errors.Join(recovery.ErrPending, err)
	}
	state, err := c.inspect(ctx, q)
	if err != nil || state != executed {
		return r, errors.Join(recovery.ErrPending, err)
	}
	next, err := c.observe(ctx, r)
	if err != nil {
		return r, err
	}
	expected := r.Plan.Target
	if q.Phase == netapi.Compensate {
		expected = r.Plan.Previous
	}
	return c.finish(ctx, r, next, op.Digest(expected))
}

func (c Coordinator) finish(ctx context.Context, r op.Record, fact op.Evidence, digest string) (op.Record, error) {
	if fact.Digest != digest {
		return r, recovery.ErrPending
	}
	next, err := c.Journal.ResolvePending(ctx, r, fact)
	if err == nil && !next.Terminal() {
		err = recovery.ErrPending
	}
	return next, err
}
