package store

import (
	"context"
	"database/sql"
	"errors"

	op "vpnguard/internal/core/operation"
)

var ErrUnresolved = errors.New("scope requires startup reconciliation")

// Head describes the latest stable policy and generation high-water mark,
// including attempts that were compensated without advancing the revision.
type Head struct {
	Revision, Generation int64
	Target               []byte
}

// LoadHead reads a consistent snapshot. Revision zero stores only a digest,
// so the owner must supply the original trusted baseline for that case.
func (s *Store) LoadHead(ctx context.Context, scope string, baseline []byte) (Head, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Head{}, err
	}
	defer tx.Rollback()
	var h Head
	var digest, id, last, appliedDigest string
	var appliedGeneration int64
	err = tx.QueryRowContext(ctx, `SELECT r.revision,r.candidate_digest,coalesce(a.operation_id,''), coalesce(a.plan_digest,''),coalesce(a.generation,0),
 coalesce((SELECT id FROM operations WHERE scope=r.scope ORDER BY generation DESC LIMIT 1),'')
 FROM revisions r LEFT JOIN applied a ON a.scope=r.scope AND a.revision=r.revision
 WHERE r.scope=? ORDER BY r.revision DESC LIMIT 1`, scope).Scan(&h.Revision, &digest, &id, &appliedDigest, &appliedGeneration, &last)
	if err != nil {
		return Head{}, err
	}
	if last != "" {
		r, err := read(ctx, tx, last)
		if err != nil {
			return Head{}, err
		}
		if !r.Terminal() {
			return Head{}, ErrUnresolved
		}
		h.Generation = r.Plan.Generation
		if r.Phase == op.Compensated {
			if err = current(ctx, tx, r); err != nil {
				if !errors.Is(err, op.ErrConflict) {
					return Head{}, err
				}
				return Head{}, ErrIntegrity
			}
			// The return to the previous target has its own generation.
			if h.Generation == 1<<63-1 {
				return Head{}, ErrIntegrity
			}
			h.Generation++
		} else if r.ID != id {
			return Head{}, ErrIntegrity
		}
	}
	if h.Revision == 0 {
		if id != "" || op.Digest(baseline) != digest {
			return Head{}, ErrIntegrity
		}
		h.Target = append([]byte(nil), baseline...)
		return h, nil
	}
	if id == "" {
		return Head{}, ErrIntegrity
	}
	r, err := read(ctx, tx, id)
	if err != nil {
		return Head{}, err
	}
	if r.Phase != op.Committed || r.Request.Base+1 != h.Revision || r.Request.Scope != scope ||
		op.Digest(r.Plan.Target) != appliedDigest || r.Plan.Generation != appliedGeneration ||
		op.Digest(r.Request.Candidate) != digest || r.Plan.Generation > h.Generation {
		return Head{}, ErrIntegrity
	}
	h.Target = r.Plan.Target
	return h, nil
}

// Lookup applies the same intent check as Admit before validating a new
// candidate against a revision that may have advanced since the first call.
func (s *Store) Lookup(ctx context.Context, q op.Request) (op.Record, bool, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return op.Record{}, false, err
	}
	defer tx.Rollback()
	return lookup(ctx, tx, q)
}

func lookup(ctx context.Context, tx *sql.Tx, q op.Request) (op.Record, bool, error) {
	if !q.Key.Valid() || len(q.Candidate) > 64<<10 {
		return op.Record{}, false, op.ErrInvalid
	}
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM operations WHERE actor=? AND scope=? AND action='policy.apply' AND idem_key=?`, q.Actor, q.Scope, q.Token).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return op.Record{}, false, nil
	}
	if err != nil {
		return op.Record{}, false, err
	}
	r, err := read(ctx, tx, id)
	if err != nil {
		return op.Record{}, false, err
	}
	if r.Request.Intent() != q.Intent() {
		return op.Record{}, false, op.ErrConflict
	}
	return r, true, nil
}
