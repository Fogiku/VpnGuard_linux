package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	op "vpnguard/internal/core/operation"
)

const MaxBatch = 64
const ackPrefix = "ack.policy:"

// Event is private to the trusted dispatcher. Revision orders one profile;
// the global SQLite sequence is never used as a client's cursor.
type Event struct {
	ID, Scope string
	Revision  int64
}
type Batch struct {
	Cursor, Watermark int64
	Events            []Event
}

func positions(ctx context.Context, tx *sql.Tx, scope string) (Batch, error) {
	var b Batch
	err := tx.QueryRowContext(ctx, `SELECT
 coalesce((SELECT watermark FROM streams WHERE stream=?),0),
 (SELECT revision FROM revisions WHERE scope=? ORDER BY revision DESC LIMIT 1)
 WHERE EXISTS(SELECT 1 FROM revisions WHERE scope=? AND revision=0)`,
		ackPrefix+scope, scope, scope).Scan(&b.Cursor, &b.Watermark)
	if errors.Is(err, sql.ErrNoRows) {
		return Batch{}, op.ErrInvalid
	}
	if err != nil {
		return Batch{}, err
	}
	if b.Cursor > b.Watermark || b.Watermark > 1<<53-1 {
		return Batch{}, ErrIntegrity
	}
	return b, nil
}

// PolicyBatch starts at the durable acknowledgement of one dispatcher per
// profile. No transaction or DB connection is held during external delivery.
func (s *Store) PolicyBatch(ctx context.Context, scope string, limit int) (Batch, error) {
	if limit < 1 || limit > MaxBatch {
		return Batch{}, op.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Batch{}, err
	}
	defer tx.Rollback()
	b, err := positions(ctx, tx, scope)
	if err != nil {
		return Batch{}, err
	}
	_, err = readEvents(ctx, tx, scope, &b, limit)
	if err != nil {
		return Batch{}, err
	}
	return b, nil
}

type replayStats struct {
	bytes          int
	oldest, newest time.Time
}

func readEvents(ctx context.Context, tx *sql.Tx, scope string, b *Batch, limit int) (replayStats, error) {
	var stats replayStats
	want := min(int64(limit), b.Watermark-b.Cursor)
	if want == 0 {
		return stats, nil
	}
	// Use the event primary key for each operation. Joining by operation_id
	// alone scans the entire policy backlog for each row in the batch.
	rows, err := tx.QueryContext(ctx, `SELECT o.id,o.base_revision,e.payload,r.created_utc FROM operations o
 JOIN revisions r ON r.scope=o.scope AND r.revision=o.base_revision+1
 JOIN outbox e ON e.event_id=o.id AND e.operation_id=o.id AND e.stream='policy' AND length(cast(e.payload AS blob))<=1024
 WHERE o.scope=? AND o.generation>? AND o.phase='committed' AND o.action='policy.apply' AND o.base_revision>=?
 ORDER BY o.generation LIMIT ?`, scope, b.Cursor, b.Cursor, want)
	if err != nil {
		return replayStats{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, payload, committed string
		var base int64
		if err = rows.Scan(&id, &base, &payload, &committed); err != nil {
			return replayStats{}, err
		}
		at, err := time.Parse(time.RFC3339Nano, committed)
		if err != nil || at.IsZero() || id == "" || base != b.Cursor+int64(len(b.Events)) {
			return replayStats{}, ErrIntegrity
		}
		expected, err := policyPayload(scope, base+1)
		if err != nil || payload != string(expected) {
			return replayStats{}, ErrIntegrity
		}
		stats.bytes += len(id) + len(payload)
		if len(b.Events) == 0 || at.Before(stats.oldest) {
			stats.oldest = at
		}
		if len(b.Events) == 0 || at.After(stats.newest) {
			stats.newest = at
		}
		b.Events = append(b.Events, Event{id, scope, base + 1})
	}
	if err = rows.Err(); err != nil {
		return replayStats{}, err
	}
	if int64(len(b.Events)) != want {
		return replayStats{}, ErrIntegrity
	}
	return stats, nil
}

// Acknowledge atomically removes the next event and advances only its
// profile's cursor. A lost response can be retried after the row is gone.
func (s *Store) Acknowledge(ctx context.Context, event Event) error {
	if event.ID == "" || event.Revision < 1 {
		return op.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	b, err := positions(ctx, tx, event.Scope)
	if err != nil {
		return err
	}
	if event.Revision > b.Cursor+1 || event.Revision > b.Watermark {
		return op.ErrConflict
	}
	var matches bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM operations
 WHERE id=? AND scope=? AND base_revision=? AND action='policy.apply' AND phase='committed')`,
		event.ID, event.Scope, event.Revision-1).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return op.ErrConflict
	}
	if event.Revision <= b.Cursor {
		return nil
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM outbox WHERE stream='policy' AND event_id=? AND operation_id=?", event.ID, event.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrIntegrity
	}
	return commitCursor(ctx, tx, event.Scope, event.Revision)
}

func commitCursor(ctx context.Context, tx *sql.Tx, scope string, revision int64) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO streams VALUES (?,?)
 ON CONFLICT(stream) DO UPDATE SET watermark=excluded.watermark`, ackPrefix+scope, revision); err != nil {
		return err
	}
	return tx.Commit()
}

// DeliverPolicy performs one bounded pass. The trusted receiver rechecks
// authorization and returns the event ID only after durably accepting it.
// Delivery is at least once. Consumers must deduplicate by ID.
func (s *Store) DeliverPolicy(ctx context.Context, scope string, limit int, receive func(context.Context, Event) (string, error)) (int, error) {
	if receive == nil {
		return 0, op.ErrInvalid
	}
	b, err := s.PolicyBatch(ctx, scope, limit)
	if err != nil {
		return 0, err
	}
	for i, e := range b.Events {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		id, err := receive(ctx, e)
		if err != nil {
			return i, err
		}
		if id != e.ID {
			return i, fmt.Errorf("receiver did not acknowledge event: %w", op.ErrConflict)
		}
		if err = s.Acknowledge(ctx, e); err != nil {
			return i, err
		}
	}
	return len(b.Events), nil
}
