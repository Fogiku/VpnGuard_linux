package pilot

import (
	"context"
	"time"

	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/store"
)

// RecoveryOperator is constructed by the exclusive recovery owner, once
// per authenticated session and profile. It is not a module or web RPC.
type RecoveryOperator struct {
	db         *store.Store
	reader     multi.Reader
	permission permission
}

// Proposal is process-local. Only Decision is suitable for display. A client
// cannot reconstruct the private review or supply an actor via the decision.
type Proposal struct {
	operator *RecoveryOperator
	review   multi.Review
}

func (p Proposal) Decision() multi.Decision { return p.review.Decision() }

func NewRecoveryOperator(db *store.Store, scope string, epoch int64, executor multi.Executor, source AccessSource) (*RecoveryOperator, error) {
	if db == nil || source == nil || executor == nil || epoch <= 0 {
		return nil, op.ErrInvalid
	}
	grant, ok := source(scope)
	const need = ViewProfile | ReviewRecovery
	if !ok || !grant.allows(scope, need, time.Now()) {
		return nil, ErrDenied
	}
	return &RecoveryOperator{db: db, reader: multi.Reader{Scope: scope, Epoch: epoch, Executor: executor, Journal: db},
		permission: permission{source: source, grant: grant, need: need}}, nil
}

func (o *RecoveryOperator) Review(ctx context.Context, id string) (Proposal, error) {
	if err := o.permission.recheck(); err != nil {
		return Proposal{}, err
	}
	v, err := o.reader.Review(ctx, id)
	if denied := o.permission.recheck(); denied != nil {
		return Proposal{}, denied
	}
	if err != nil {
		return Proposal{}, err
	}
	return Proposal{operator: o, review: v}, nil
}

// Confirm consumes the operator's exact selection. Even after authorization,
// Resolve seals and rereads the receipts. The store checks the same grant
// just before committing the transition and its associated audit entry.
func (o *RecoveryOperator) Confirm(ctx context.Context, p Proposal, selected multi.Decision) (op.Phase, error) {
	if p.operator != o || selected != p.Decision() {
		return "", op.ErrConflict
	}
	if err := o.permission.recheck(); err != nil {
		return "", err
	}
	rd := o.reader
	g := o.permission.grant
	rd.Journal = store.ReviewedJournal{Store: o.db, Actor: g.Actor, Scope: g.Scope, ID: selected.ID,
		GrantRevision: g.Revision, Action: string(selected.Action), Recheck: o.permission.recheck}
	return rd.Resolve(ctx, p.review, func(_ context.Context, d multi.Decision) error {
		if d != selected {
			return op.ErrConflict
		}
		return o.permission.recheck()
	})
}

func (o *RecoveryOperator) History(ctx context.Context, id string) ([]store.OperatorEntry, error) {
	access := o.permission
	access.need |= ReadHistory
	if err := access.recheck(); err != nil {
		return nil, err
	}
	history, err := o.db.OperatorHistory(ctx, access.grant.Scope, id)
	if denied := access.recheck(); denied != nil {
		return nil, denied
	}
	return history, err
}
