package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	op "vpnguard/internal/core/operation"
)

const reviewPrefix = "recovery.v1:"

// ReviewedJournal is scoped to one trusted control-plane decision, never
// passed to a client. Recheck must not block or reenter the store.
type ReviewedJournal struct {
	*Store
	Actor, Scope, ID, Action string
	GrantRevision            uint64
	Recheck                  func() error
}

// OperatorEntry records the operator separately from the original author.
// The operation ID is also the correlation ID for a policy.apply command.
type OperatorEntry struct {
	Actor, Scope, ID, Action string
	GrantRevision            uint64
	Base, Generation, Epoch  int64
	Phase                    op.Phase
	At                       time.Time
}

func (j ReviewedJournal) CancelPending(ctx context.Context, r op.Record) (op.Record, error) {
	if !r.Claimed || r.Cancelled || j.Action != "request_cancel" {
		return op.Record{}, op.ErrConflict
	}
	return j.decide(ctx, r, op.Cancel, op.Evidence{})
}

func (j ReviewedJournal) ResolvePending(ctx context.Context, r op.Record, f op.Evidence) (op.Record, error) {
	if j.Action != "confirm_previous" && j.Action != "confirm_target" {
		return op.Record{}, op.ErrConflict
	}
	return j.decide(ctx, r, op.Resolve, f)
}

func (j ReviewedJournal) decide(ctx context.Context, r op.Record, a op.Action, f op.Evidence) (op.Record, error) {
	if j.Store == nil || j.Recheck == nil || j.GrantRevision == 0 ||
		!(op.Key{Actor: j.Actor, Scope: j.Scope, Token: j.ID}).Valid() {
		return op.Record{}, op.ErrInvalid
	}
	if r.Phase != op.Recovery || r.ID != j.ID || r.Request.Scope != j.Scope {
		return op.Record{}, op.ErrConflict
	}
	if err := j.Recheck(); err != nil {
		return op.Record{}, err
	}
	return j.Store.transition(ctx, r.ID, a, f, &r, &j)
}

// Insert immediately before the normal phase entry, in the same transaction.
// A changed outcome (including expired evidence) rolls back both records.
func (j ReviewedJournal) audit(ctx context.Context, tx *sql.Tx, r op.Record) error {
	if j.Action == "request_cancel" && r.Phase != op.Compensating ||
		j.Action == "confirm_previous" && r.Phase != op.Compensated ||
		j.Action == "confirm_target" && r.Phase != op.Committed {
		return op.ErrConflict
	}
	entry := OperatorEntry{Actor: j.Actor, Scope: j.Scope, ID: j.ID, Action: j.Action, GrantRevision: j.GrantRevision,
		Base: r.Request.Base, Generation: r.Plan.Generation, Epoch: r.Plan.Epoch, Phase: r.Phase, At: r.Updated}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	return appendAudit(ctx, tx, r.ID, reviewPrefix+string(b), stamp(r.Updated))
}

// OperatorHistory returns at most a cancellation and a final confirmation.
// It exposes neither request tokens nor the values in resource receipts.
func (s *Store) OperatorHistory(ctx context.Context, scope, id string) ([]OperatorEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.result,a.recorded_utc FROM audit a JOIN operations o ON o.id=a.operation_id
 WHERE o.scope=? AND o.id=? AND a.result GLOB 'recovery.v1:*' ORDER BY a.sequence LIMIT 3`, scope, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []OperatorEntry
	for rows.Next() {
		var payload, at string
		if err = rows.Scan(&payload, &at); err != nil {
			return nil, err
		}
		var e OperatorEntry
		if len(entries) >= 2 || len(payload) > 4096 || json.Unmarshal([]byte(payload[len(reviewPrefix):]), &e) != nil ||
			e.Scope != scope || e.ID != id || stamp(e.At) != at {
			return nil, ErrIntegrity
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}
