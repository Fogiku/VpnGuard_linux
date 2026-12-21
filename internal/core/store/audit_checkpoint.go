package store

import (
	"context"
	"database/sql"
	"unicode/utf8"
)

// AuditCheckpoint is a commitment to a prefix of one installation's journal.
// The host must authenticate and persist it outside the database restore
// domain, scoped to this installation. It contains no operator or request data.
type AuditCheckpoint struct {
	Sequence int64
	Digest   string
}

// AuditGenesis is only for initial enrollment. Never substitute it for
// a missing checkpoint when reopening a previously enrolled store.
func AuditGenesis() AuditCheckpoint { return AuditCheckpoint{0, "genesis"} }

// OpenAudited requires a nonempty externally confirmed prefix. Check it
// during both read-only validation and opening the writer. Newer records
// are checked for consistency, but are not yet independently attested.
func OpenAudited(ctx context.Context, path string, required AuditCheckpoint) (*Store, error) {
	if required.Sequence <= 0 {
		return nil, ErrIntegrity
	}
	return open(ctx, path, false, required)
}

// NextAuditCheckpoint validates a consistent snapshot including the last
// confirmed prefix. Publish the result with compare-and-swap against previous
// after this returns, without holding the SQLite connection during export.
func (s *Store) NextAuditCheckpoint(ctx context.Context, previous AuditCheckpoint) (AuditCheckpoint, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AuditCheckpoint{}, err
	}
	defer tx.Rollback()
	return auditHead(ctx, tx, previous)
}

func auditHead(ctx context.Context, tx *sql.Tx, required AuditCheckpoint) (AuditCheckpoint, error) {
	head := AuditGenesis()
	if required.Sequence < 0 || required.Sequence == 0 && required != head {
		return AuditCheckpoint{}, ErrIntegrity
	}
	rows, err := tx.QueryContext(ctx, "SELECT sequence,operation_id,result,recorded_utc,previous_hash,digest FROM audit ORDER BY sequence")
	if err != nil {
		return AuditCheckpoint{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var next AuditCheckpoint
		var id, phase, at, prev string
		if err := rows.Scan(&next.Sequence, &id, &phase, &at, &prev, &next.Digest); err != nil {
			return AuditCheckpoint{}, err
		}
		// JSON replaces malformed UTF-8. Reject it before hashing so a damaged
		// byte sequence cannot be treated as its normalized replacement.
		if next.Sequence != head.Sequence+1 || prev != head.Digest ||
			!utf8.ValidString(id) || !utf8.ValidString(phase) || !utf8.ValidString(at) ||
			next.Digest != auditDigest(id, phase, at, prev) ||
			next.Sequence == required.Sequence && next != required {
			return AuditCheckpoint{}, ErrIntegrity
		}
		head = next
	}
	if err := rows.Err(); err != nil {
		return AuditCheckpoint{}, err
	}
	if head.Sequence < required.Sequence {
		return AuditCheckpoint{}, ErrIntegrity
	}
	return head, nil
}
