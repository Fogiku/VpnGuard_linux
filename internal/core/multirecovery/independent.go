package multirecovery

import (
	"context"
	"slices"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
)

// ResourceState binds an executor's observed limit and receipt to the owner
// of recovery. Term advances independently of the immutable operation epoch.
type ResourceState struct {
	Term uint64
	Receipt
}

// Resource is a trusted single-resource endpoint. CompareAndSwap must check
// the entire expected state, actual value, context and expiration at execution,
// then atomically persist the change under its own local serialization.
// All writers honor Sealed, including delayed forward grants. Seals survive
// restarts and cannot be released while the journal reserves the resource.
// Only the trusted host has direct access to endpoints and chooses terms.
type Resource interface {
	Read(context.Context) (ResourceState, error)
	CompareAndSwap(ctx context.Context, expected, next ResourceState, expires time.Time) error
}

// Independent implements Executor for a single reserved operation. There is
// no shared executor lock. While sealed, only the last applied limit can be
// undone, and a term change fences that limit before moving any other fence.
type Independent struct {
	journal recovery.Journal
	probe   recovery.Probe
	term    uint64
	members []Resource
}

func NewIndependent(j recovery.Journal, r op.Record, term uint64, members map[string]Resource) (*Independent, error) {
	if j == nil || r.Terminal() || term == 0 || r.ID == "" || len(members) != len(r.Plan.Resources) {
		return nil, op.ErrInvalid
	}
	if _, _, err := decode(r); err != nil {
		return nil, err
	}
	p := recovery.Probe{ID: r.ID, Scope: r.Request.Scope, Epoch: r.Plan.Epoch, Generation: r.Plan.Generation, Resources: slices.Clone(r.Plan.Resources)}
	g := &Independent{journal: j, probe: p, term: term}
	for _, name := range p.Resources {
		if members[name] == nil {
			return nil, op.ErrInvalid
		}
		g.members = append(g.members, members[name])
	}
	return g, nil
}

func (g *Independent) matches(p recovery.Probe) bool {
	q := g.probe
	return p.ID == q.ID && p.Scope == q.Scope && p.Epoch == q.Epoch && p.Generation == q.Generation && slices.Equal(p.Resources, q.Resources)
}

type collection struct {
	checkpoint op.Record
	current    []ResourceState
	view       Snapshot
	applied    int
}

// collect validates every observation against the journal before the first
// mutation. A second identical pass establishes an overlapping snapshot:
// sealed values cannot change back and ownership terms never decrease.
func (g *Independent) collect(ctx context.Context, seal, transfer bool) (collection, error) {
	var zero collection
	p := g.probe
	r, err := g.journal.Get(ctx, p.ID)
	if err != nil {
		return zero, err
	}
	if r.Terminal() || r.ID != p.ID || r.Request.Scope != p.Scope || r.Plan.Generation != p.Generation ||
		r.Plan.Epoch != p.Epoch || !slices.Equal(r.Plan.Resources, p.Resources) {
		return zero, op.ErrConflict
	}
	old, next, err := decode(r)
	if err != nil {
		return zero, err
	}
	start := time.Now()
	v := Snapshot{RecoveryTerm: g.term, Expires: start.Add(time.Minute)}
	var states []ResourceState
	for i, m := range g.members {
		s, err := m.Read(ctx)
		if err != nil {
			return zero, err
		}
		if s.Term != g.term && (!transfer || s.Term != g.term+1) {
			return zero, &Issue{Resource: p.Resources[i], Reason: WrongOwner}
		}
		e := s.Receipt
		if seal && !e.Sealed {
			if e.Generation == 0 && e.ID == "" && e.Step == 0 && e.Before == 0 && e.Target == 0 {
				e.ID, e.Generation, e.Step, e.Before = p.ID, p.Generation, Untouched, e.Actual
			} else if e.Step != Applied {
				return zero, op.ErrConflict
			}
			e.Sealed = true
		}
		v.Receipts = append(v.Receipts, e)
		states = append(states, s)
	}
	v.Recorded = time.Now()
	_, n, err := verify(v, start, r, old, next)
	if err != nil {
		return zero, err
	}
	for i, m := range g.members {
		if seal && !states[i].Sealed {
			fenced := ResourceState{Term: g.term, Receipt: v.Receipts[i]}
			if err := m.CompareAndSwap(ctx, states[i], fenced, v.Expires); err != nil {
				return zero, err
			}
			states[i] = fenced
		}
	}
	v.Recorded = time.Now()
	for i, m := range g.members {
		s, err := m.Read(ctx)
		if err != nil {
			return zero, err
		}
		if s != states[i] {
			return zero, &Issue{Resource: p.Resources[i], Reason: Changed}
		}
	}
	if !time.Now().Before(v.Expires) {
		return zero, op.ErrExpired
	}
	return collection{r, states, v, n}, ctx.Err()
}

func (g *Independent) Seal(ctx context.Context, p recovery.Probe) (Snapshot, error) {
	if !g.matches(p) {
		return Snapshot{}, op.ErrConflict
	}
	c, err := g.collect(ctx, true, false)
	return c.view, err
}

func (g *Independent) Undo(ctx context.Context, v Snapshot, name string) error {
	if v.RecoveryTerm != g.term || !time.Now().Before(v.Expires) {
		return op.ErrConflict
	}
	c, err := g.collect(ctx, false, false)
	if err != nil {
		return err
	}
	if c.applied == 0 || !slices.Equal(c.view.Receipts, v.Receipts) {
		return op.ErrConflict
	}
	i := c.applied - 1
	s := c.current[i]
	if s.Name != name {
		return op.ErrConflict
	}
	if !c.checkpoint.Cancelled || !c.checkpoint.Claimed || v.Expires.After(c.view.Expires) {
		return op.ErrConflict
	}
	if _, err := g.journal.CancelPending(ctx, c.checkpoint); err != nil {
		return err
	}
	next := s
	next.Step, next.Actual = Undone, s.Before
	return g.members[i].CompareAndSwap(ctx, s, next, v.Expires)
}

// HandoverRecovery moves a sealed operation to from+1. The host stops the
// previous journal worker before transfer. Already sent inverse writes may
// still be in flight. Changing the only mutable tail first makes them lose
// their local CAS, or the transfer itself loses and needs a fresh read.
// On interruption retry with the same from. A mixed group admits neither
// worker. Start the new worker only after the final verification succeeds.
func HandoverRecovery(ctx context.Context, j recovery.Journal, r op.Record, from uint64, members map[string]Resource) error {
	if from == ^uint64(0) {
		return op.ErrInvalid
	}
	g, err := NewIndependent(j, r, from, members)
	if err != nil {
		return err
	}
	c, err := g.collect(ctx, false, true)
	if err != nil {
		return err
	}
	first := max(0, c.applied-1)
	// Interrupted transfers leave exactly a prefix in the new term. Do
	// not normalize an arbitrary mixture of ownership records.
	pending := false
	for offset := range g.members {
		i := (first + offset) % len(g.members)
		if c.current[i].Term == from {
			pending = true
		} else if pending {
			return &Issue{Resource: g.probe.Resources[i], Reason: WrongOwner}
		}
	}
	for offset := range g.members {
		i := (first + offset) % len(g.members)
		s := c.current[i]
		if s.Term == from+1 {
			continue
		}
		next := s
		next.Term++
		if err := g.members[i].CompareAndSwap(ctx, s, next, c.view.Expires); err != nil {
			return err
		}
	}
	g.term++
	after, err := g.collect(ctx, false, false)
	if err != nil {
		return err
	}
	if !slices.Equal(after.view.Receipts, c.view.Receipts) {
		return op.ErrConflict
	}
	return nil
}
