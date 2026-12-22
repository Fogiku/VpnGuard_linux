package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"time"

	op "vpnguard/internal/core/operation"
)

// ReplayLimits bounds a single dispatcher's entire pending replay. MaxBytes
// counts UTF-8 bytes of event IDs and stored JSON payloads. The durable outbox
// is retained until acknowledgement, even when a snapshot is required.
type ReplayLimits struct {
	MaxEvents, MaxBytes int
	MaxAge              time.Duration
}

type ResyncReason string

const (
	PositionGap ResyncReason = "position_gap"
	EventLimit  ResyncReason = "event_limit"
	ByteLimit   ResyncReason = "byte_limit"
	AgeLimit    ResyncReason = "age_limit"
)

// PolicyReplay contains either contiguous events or a replacement snapshot.
// Cursor is the durable position before delivery. Watermark is profile-local.
type PolicyReplay struct {
	Batch
	Reason   ResyncReason
	Snapshot *PolicySnapshot
}

// PolicySnapshot describes the last committed policy, never a live observation.
// Generation and CommittedAt belong to that commit, even if a later attempt
// was compensated. At revision zero only the trusted baseline digest exists.
type PolicySnapshot struct {
	Scope, EventID                string
	Cursor, Watermark, Generation int64
	CommittedAt                   time.Time
	Candidate, Target             []byte
	TargetDigest                  string
}

// CatchUpPolicy reads a consistent cut for the trusted dispatcher. After is
// the receiver's durable position. Any disagreement requires resynchronization.
// Recheck access before forwarding each event or snapshot. Acknowledge only
// after durable acceptance, then resume at the acknowledged revision.
func (s *Store) CatchUpPolicy(ctx context.Context, scope string, after int64, limits ReplayLimits) (PolicyReplay, error) {
	if after < 0 || limits.MaxEvents < 1 || limits.MaxEvents > MaxBatch || limits.MaxBytes < 1 || limits.MaxAge <= 0 {
		return PolicyReplay{}, op.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PolicyReplay{}, err
	}
	defer tx.Rollback()
	b, err := positions(ctx, tx, scope)
	if err != nil {
		return PolicyReplay{}, err
	}
	var reason ResyncReason
	switch {
	case after != b.Cursor:
		reason = PositionGap
	case b.Watermark-b.Cursor > int64(limits.MaxEvents):
		reason = EventLimit
	case b.Watermark == b.Cursor:
		return PolicyReplay{Batch: b}, nil
	default:
		stats, err := readEvents(ctx, tx, scope, &b, limits.MaxEvents)
		if err != nil {
			return PolicyReplay{}, err
		}
		now := s.now()
		switch {
		case stats.bytes > limits.MaxBytes:
			reason = ByteLimit
		case stats.newest.After(now) || stats.oldest.Before(now.Add(-limits.MaxAge)):
			reason = AgeLimit
		default:
			return PolicyReplay{Batch: b}, nil
		}
		b.Events = nil
	}

	snap, err := policySnapshot(ctx, tx, scope, b.Cursor, b.Watermark, b.Watermark)
	if err != nil {
		return PolicyReplay{}, err
	}
	return PolicyReplay{Batch: b, Reason: reason, Snapshot: &snap}, nil
}

func policySnapshot(ctx context.Context, tx *sql.Tx, scope string, cursor, revision, head int64) (PolicySnapshot, error) {
	snap := PolicySnapshot{Scope: scope, Cursor: cursor, Watermark: revision}
	var digest, created string
	err := tx.QueryRowContext(ctx, `SELECT candidate_digest,created_utc FROM revisions WHERE scope=? AND revision=?`, scope, revision).Scan(&digest, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return PolicySnapshot{}, ErrIntegrity
	}
	if err != nil {
		return PolicySnapshot{}, err
	}
	snap.CommittedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil || snap.CommittedAt.IsZero() {
		return PolicySnapshot{}, ErrIntegrity
	}
	if revision == 0 {
		snap.TargetDigest = digest
		return snap, nil
	}
	if revision == head {
		err = tx.QueryRowContext(ctx, `SELECT operation_id,generation,plan_digest FROM applied WHERE scope=? AND revision=?`,
			scope, revision).Scan(&snap.EventID, &snap.Generation, &snap.TargetDigest)
	} else {
		// Applied has moved since delivery. Use the immutable commit.
		err = tx.QueryRowContext(ctx, `SELECT id,generation,plan_digest FROM operations
 WHERE scope=? AND generation>=? AND base_revision=? AND phase='committed' ORDER BY generation DESC LIMIT 1`,
			scope, revision, revision-1).Scan(&snap.EventID, &snap.Generation, &snap.TargetDigest)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return PolicySnapshot{}, ErrIntegrity
	}
	if err != nil {
		return PolicySnapshot{}, err
	}
	r, err := read(ctx, tx, snap.EventID)
	if err != nil {
		return PolicySnapshot{}, err
	}
	if r.Request.Scope != scope || r.Request.Base+1 != revision || r.Phase != op.Committed ||
		r.Plan.Generation != snap.Generation || op.Digest(r.Plan.Target) != snap.TargetDigest ||
		op.Digest(r.Request.Candidate) != digest || stamp(r.Updated) != created {
		return PolicySnapshot{}, ErrIntegrity
	}
	snap.Candidate, snap.Target = r.Request.Candidate, r.Plan.Target
	return snap, nil
}

// AcknowledgeSnapshot consumes exactly the confirmed prefix. New commits
// during delivery remain pending. A competing acknowledgement invalidates
// the old cut except for an idempotent retry at the same watermark.
func (s *Store) AcknowledgeSnapshot(ctx context.Context, snap PolicySnapshot) error {
	if snap.Scope == "" || snap.Cursor < 0 || snap.Cursor > snap.Watermark || snap.Watermark > 0 && snap.EventID == "" {
		return op.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	b, err := positions(ctx, tx, snap.Scope)
	if err != nil {
		return err
	}
	if snap.Watermark > b.Watermark || b.Cursor != snap.Cursor && b.Cursor != snap.Watermark {
		return op.ErrConflict
	}
	actual, err := policySnapshot(ctx, tx, snap.Scope, snap.Cursor, snap.Watermark, b.Watermark)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, snap) {
		return op.ErrConflict
	}
	if b.Cursor == snap.Watermark {
		return nil
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE stream='policy' AND event_id=operation_id
 AND event_id IN (SELECT id FROM operations WHERE scope=? AND generation>? AND phase='committed'
 AND action='policy.apply' AND base_revision>=? AND base_revision<?)`, snap.Scope, b.Cursor, b.Cursor, snap.Watermark)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != snap.Watermark-b.Cursor {
		return ErrIntegrity
	}
	return commitCursor(ctx, tx, snap.Scope, snap.Watermark)
}
