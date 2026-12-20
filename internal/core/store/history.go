package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	op "vpnguard/internal/core/operation"
)

// HistoryEntry omits the idempotency key and the executor's authority.
// A compiled target may differ from the configuration that produced it.
type HistoryEntry struct {
	Revision                    int64
	Actor, Reason               string
	CommittedUTC                time.Time
	Previous, Candidate, Target []byte
}

type HistoryPage struct {
	Watermark int64
	Entries   []HistoryEntry
}

// History returns confirmed changes in revision order, strictly after the
// given revision. Zero is the baseline. Each page uses one read snapshot,
// independent of outbox retention and pending or compensated attempts.
func (s *Store) History(ctx context.Context, scope string, after int64, limit int) (HistoryPage, error) {
	if after < 0 || limit < 1 || limit > MaxBatch {
		return HistoryPage{}, op.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return HistoryPage{}, err
	}
	defer tx.Rollback()
	var page HistoryPage
	err = tx.QueryRowContext(ctx, `SELECT revision FROM revisions WHERE scope=?
 AND EXISTS (SELECT 1 FROM revisions WHERE scope=? AND revision=0)
 ORDER BY revision DESC LIMIT 1`, scope, scope).Scan(&page.Watermark)
	if errors.Is(err, sql.ErrNoRows) {
		return HistoryPage{}, op.ErrInvalid
	}
	if err != nil {
		return HistoryPage{}, err
	}
	if page.Watermark > 1<<53-1 {
		return HistoryPage{}, ErrIntegrity
	}
	if after > page.Watermark {
		return HistoryPage{}, op.ErrConflict
	}
	// Generation increases on each attempt, so generation > after is a
	// safe lower bound for the (scope, generation) index even after undo.
	want := min(int64(limit), page.Watermark-after)
	rows, err := tx.QueryContext(ctx, `SELECT id,base_revision FROM operations
 WHERE scope=? AND generation>? AND base_revision>=? AND phase='committed'
 ORDER BY generation LIMIT ?`, scope, after, after, want+1)
	if err != nil {
		return HistoryPage{}, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		var base int64
		if err = rows.Scan(&id, &base); err != nil {
			return HistoryPage{}, err
		}
		if base != after+int64(len(ids)) || base >= page.Watermark {
			return HistoryPage{}, ErrIntegrity
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return HistoryPage{}, err
	}
	if int64(len(ids)) != min(want+1, page.Watermark-after) {
		return HistoryPage{}, ErrIntegrity
	}
	for _, id := range ids[:want] {
		entry, err := historyEntry(ctx, tx, id)
		if err != nil {
			return HistoryPage{}, err
		}
		page.Entries = append(page.Entries, entry)
	}
	return page, nil
}

func historyEntry(ctx context.Context, tx *sql.Tx, id string) (HistoryEntry, error) {
	r, err := read(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return HistoryEntry{}, ErrIntegrity
	}
	if err != nil {
		return HistoryEntry{}, err
	}
	q := r.Request
	// A successful commit must still have satisfied admission at commit
	// time, including actor validity and the original deadline.
	if _, err = op.New(id, q, r.Plan, r.Updated); err != nil || !r.Claimed || r.Cancelled || r.Phase != op.Committed {
		return HistoryEntry{}, ErrIntegrity
	}
	reason := q.Reason
	if reason == "" {
		reason = "verified" // pre-workflow checkpoints, as in publish
	}
	// Check the accepted operation against both the publication and the
	// preceding applied plan, even at a page boundary. Only revision zero
	// has no operation, so its digest comes from InitScope.
	var matches bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM revisions v JOIN revisions b ON b.scope=v.scope AND b.revision=v.revision-1
 WHERE v.scope=? AND v.revision=? AND v.actor=? AND v.reason=? AND v.created_utc=?
 AND v.candidate_digest=? AND ?=CASE WHEN b.revision=0 THEN b.candidate_digest ELSE
 (SELECT plan_digest FROM operations WHERE scope=v.scope AND generation<?
  AND phase='committed' AND base_revision=b.revision-1 ORDER BY generation DESC LIMIT 1) END)`,
		q.Scope, q.Base+1, q.Actor, reason, stamp(r.Updated), op.Digest(q.Candidate), op.Digest(r.Plan.Previous), r.Plan.Generation).Scan(&matches)
	if err != nil {
		return HistoryEntry{}, err
	}
	if !matches {
		return HistoryEntry{}, ErrIntegrity
	}
	return HistoryEntry{
		Revision: q.Base + 1, Actor: q.Actor, Reason: reason, CommittedUTC: r.Updated.UTC(),
		Previous: r.Plan.Previous, Candidate: q.Candidate, Target: r.Plan.Target,
	}, nil
}
