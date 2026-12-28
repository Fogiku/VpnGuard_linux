package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	op "vpnguard/internal/core/operation"
)

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// InitScope establishes the verified generation-zero baseline once.
// No operation can implicitly enroll a new scope.
func (s *Store) InitScope(ctx context.Context, scope string, baseline []byte) error {
	if !(op.Key{Actor: "bootstrap", Scope: scope, Token: "init"}).Valid() || len(baseline) == 0 || len(baseline) > 64<<10 {
		return op.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.checkAdmission(ctx, tx); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO revisions VALUES (?,0,?,'bootstrap','initial plan',?)", scope, op.Digest(baseline), stamp(s.now()))
	if err != nil {
		return err
	}
	return s.commitAdmission(ctx, tx)
}

func current(ctx context.Context, tx *sql.Tx, r op.Record) error {
	var revision int64
	var digest string
	err := tx.QueryRowContext(ctx, `SELECT r.revision, CASE WHEN r.revision=0 THEN r.candidate_digest ELSE coalesce(a.plan_digest,'') END
 FROM revisions r LEFT JOIN applied a ON a.scope=r.scope AND a.revision=r.revision
 WHERE r.scope=? ORDER BY r.revision DESC LIMIT 1`, r.Request.Scope).Scan(&revision, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return op.ErrConflict
	}
	if err != nil {
		return err
	}
	if revision != r.Request.Base || digest != op.Digest(r.Plan.Previous) {
		return op.ErrConflict
	}
	return nil
}

// Admit commits the checkpoint and all reservations together. Even an expired
// replay returns the original status. It never grants permission to dispatch.
func (s *Store) Admit(ctx context.Context, q op.Request, p op.Plan) (op.Record, bool, error) {
	var zero op.Record
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	if prior, found, err := lookup(ctx, tx, q); err != nil || found {
		return prior, false, err
	}
	r, err := op.New(rand.Text(), q, p, s.now())
	if err != nil {
		return zero, false, err
	}
	if err = current(ctx, tx, r); err != nil {
		return zero, false, err
	}
	// Keep the generation and single_transition index lookups separate.
	// Combining the predicates with OR scans the scope's entire history.
	// A compensation consumes generation+1 as well (see LoadHead).
	var busy bool
	err = tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM operations WHERE scope=? AND generation>=?)
 OR EXISTS(SELECT 1 FROM operations WHERE scope=? AND generation=? AND phase='compensated')
 OR EXISTS(SELECT 1 FROM operations WHERE scope=? AND phase NOT IN ('committed','compensated'))`,
		q.Scope, p.Generation, q.Scope, p.Generation-1, q.Scope).Scan(&busy)
	if err != nil {
		return zero, false, err
	}
	if busy {
		return zero, false, op.ErrConflict
	}
	if err = s.checkAdmission(ctx, tx); err != nil {
		return zero, false, err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return zero, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO operations VALUES (?,?,?,'policy.apply',?,?,?,?,?,?,?,?,'accepted')`,
		r.ID, q.Actor, q.Scope, q.Token, q.Intent(), q.Base, p.Generation, op.Digest(r.Plan.Target), stamp(q.Deadline), r.ID, op.Digest(body))
	if err != nil {
		return zero, false, err
	}
	for _, resource := range r.Plan.Resources {
		res, err := tx.ExecContext(ctx, "INSERT INTO reservations VALUES (?,?) ON CONFLICT(resource) DO NOTHING", resource, r.ID)
		if err != nil {
			return zero, false, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return zero, false, op.ErrConflict
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO checkpoints VALUES (?,?)", r.ID, body); err != nil {
		return zero, false, err
	}
	if err = audit(ctx, tx, r); err != nil {
		return zero, false, err
	}
	if err = s.commitAdmission(ctx, tx); err != nil {
		return zero, false, err
	}
	return r, true, nil
}

// Pending returns one bounded startup page. Fetch the original inputs by ID
// for reconciliation. Never use this list as a dispatch queue.
func (s *Store) Pending(ctx context.Context, after string) ([]string, error) {
	return pending(ctx, s.db, after)
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

const pendingSQL = `SELECT id FROM operations WHERE phase NOT IN ('committed','compensated')
 AND id>? ORDER BY id LIMIT 64`

func pending(ctx context.Context, q queryer, after string) ([]string, error) {
	rows, err := q.QueryContext(ctx, pendingSQL, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) Get(ctx context.Context, id string) (op.Record, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return op.Record{}, err
	}
	defer tx.Rollback()
	return read(ctx, tx, id)
}

func read(ctx context.Context, tx *sql.Tx, id string) (op.Record, error) {
	var zero, r op.Record
	var body []byte
	var digest, deadline, intent, target string
	var key op.Key
	var base, generation int64
	var phase op.Phase
	err := tx.QueryRowContext(ctx, `SELECT c.body,o.checkpoint_digest,o.actor,o.scope,o.idem_key,o.base_revision,o.generation,
 o.deadline,o.intent_digest,o.plan_digest,o.phase FROM operations o LEFT JOIN checkpoints c ON c.operation_id=o.id
 WHERE o.id=? AND o.action='policy.apply'`, id).Scan(&body, &digest, &key.Actor, &key.Scope, &key.Token, &base, &generation, &deadline, &intent, &target, &phase)
	if err != nil {
		return zero, err
	}
	if op.Digest(body) != digest || json.Unmarshal(body, &r) != nil || r.ID != id || r.Request.Key != key || r.Request.Base != base ||
		r.Plan.Generation != generation || stamp(r.Request.Deadline) != deadline || r.Request.Intent() != intent || op.Digest(r.Plan.Target) != target || r.Phase != phase {
		return zero, ErrIntegrity
	}
	rows, err := tx.QueryContext(ctx, "SELECT resource FROM reservations WHERE operation_id=? ORDER BY resource", id)
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	var held []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return zero, err
		}
		held = append(held, name)
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	if r.Terminal() && len(held) > 0 || !r.Terminal() && !slices.Equal(held, r.Plan.Resources) {
		return zero, ErrIntegrity
	}
	return r, nil
}

// Advance serializes a transition with competing writers. Dispatch is allowed
// only after Claim returns successfully. An ambiguous commit requires read-back.
func (s *Store) Advance(ctx context.Context, id string, action op.Action, fact op.Evidence) (op.Record, error) {
	return s.advance(ctx, id, action, fact, nil)
}

// CheckRecovery validates a repeated, inconclusive startup probe without
// writing an identical checkpoint to the WAL. Only the exclusive startup
// owner can use this shortcut. Concurrent runtime probes must still use
// ResolvePending so even a failed probe invalidates older in-flight reads.
func (s *Store) CheckRecovery(ctx context.Context, expected op.Record) error {
	if expected.Phase != op.Recovery {
		return op.ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := read(ctx, tx, expected.ID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(r, expected) {
		return op.ErrConflict
	}
	return current(ctx, tx, r)
}

// ResolvePending consumes a read-back only if the checkpoint still matches
// the one read before the external observation, including its cancellation flag.
func (s *Store) ResolvePending(ctx context.Context, expected op.Record, fact op.Evidence) (op.Record, error) {
	return s.advance(ctx, expected.ID, op.Resolve, fact, &expected)
}

func (s *Store) advance(ctx context.Context, id string, action op.Action, fact op.Evidence, expected *op.Record) (op.Record, error) {
	return s.transition(ctx, id, action, fact, expected, nil)
}

func (s *Store) transition(ctx context.Context, id string, action op.Action, fact op.Evidence, expected *op.Record, operator *ReviewedJournal) (op.Record, error) {
	var zero op.Record
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	r, err := read(ctx, tx, id)
	if err != nil {
		return zero, err
	}
	if expected != nil && (r.Terminal() || !reflect.DeepEqual(r, *expected)) {
		return zero, op.ErrConflict
	}
	if !r.Terminal() {
		if err = current(ctx, tx, r); err != nil {
			return zero, err
		}
	}
	next, err := r.Next(action, fact, s.now())
	if err != nil {
		return zero, err
	}
	if r.Terminal() || action == op.Cancel && r.Cancelled {
		return next, nil
	}
	if action == op.Claim {
		if err = s.checkAdmission(ctx, tx); err != nil {
			return zero, err
		}
	}
	body, err := json.Marshal(next)
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE operations SET phase=?,checkpoint_digest=? WHERE id=?", next.Phase, op.Digest(body), id); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE checkpoints SET body=? WHERE operation_id=?", body, id); err != nil {
		return zero, err
	}
	if next.Phase == op.Committed {
		if err = publish(ctx, tx, next); err != nil {
			return zero, err
		}
	}
	if next.Terminal() {
		if _, err = tx.ExecContext(ctx, "DELETE FROM reservations WHERE operation_id=?", id); err != nil {
			return zero, err
		}
	}
	if operator != nil {
		if err = operator.audit(ctx, tx, next); err != nil {
			return zero, err
		}
	}
	if err = audit(ctx, tx, next); err != nil {
		return zero, err
	}
	if operator != nil {
		if err = operator.Recheck(); err != nil {
			return zero, err
		}
	}
	if action == op.Claim {
		if err = s.checkAdmission(ctx, tx); err != nil {
			return zero, err
		}
	}
	// The writes, storage check and operator recheck may have consumed the
	// remaining lease. Roll back the *whole* transaction before handing it to
	// SQLite for commit. Undo remains possible past the command deadline, but
	// even that result must still be backed by a live independent observation.
	if action == op.Claim || action == op.Resolve && next.Terminal() {
		now := s.now()
		if now.Before(next.Updated) {
			return zero, op.ErrInvalid
		}
		if action == op.Resolve && !now.Before(fact.Expires) ||
			(action == op.Claim || next.Phase == op.Committed) && !now.Before(r.Request.Deadline) {
			return zero, op.ErrExpired
		}
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return next, nil
}

func publish(ctx context.Context, tx *sql.Tx, r op.Record) error {
	q := r.Request
	revision := q.Base + 1
	_, err := tx.ExecContext(ctx, "INSERT INTO revisions VALUES (?,?,?,?,coalesce(nullif(?,''),'verified'),?)", q.Scope, revision, op.Digest(q.Candidate), q.Actor, q.Reason, stamp(r.Updated))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO applied VALUES (?,?,?,?,?) ON CONFLICT(scope) DO UPDATE SET
 revision=excluded.revision,generation=excluded.generation,operation_id=excluded.operation_id,plan_digest=excluded.plan_digest`,
		q.Scope, revision, r.Plan.Generation, r.ID, op.Digest(r.Plan.Target))
	if err != nil {
		return err
	}
	var seq int64
	err = tx.QueryRowContext(ctx, "UPDATE streams SET watermark=watermark+1 WHERE stream='policy' RETURNING watermark").Scan(&seq)
	if err != nil {
		return err
	}
	payload, err := policyPayload(q.Scope, revision)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO outbox VALUES (?,'policy',?,?,?)", r.ID, seq, r.ID, string(payload))
	return err
}

func policyPayload(scope string, revision int64) ([]byte, error) {
	return json.Marshal(map[string]any{"type": "policy.committed", "scope": scope, "revision": revision})
}

func audit(ctx context.Context, tx *sql.Tx, r op.Record) error {
	return appendAudit(ctx, tx, r.ID, string(r.Phase), stamp(r.Updated))
}

func appendAudit(ctx context.Context, tx *sql.Tx, id, result, at string) error {
	var previous string
	err := tx.QueryRowContext(ctx, "SELECT coalesce((SELECT digest FROM audit ORDER BY sequence DESC LIMIT 1),'genesis')").Scan(&previous)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO audit VALUES (NULL,?,?,?,?,?)", id, result, at, previous, auditDigest(id, result, at, previous))
	return err
}

func auditDigest(id, phase, at, previous string) string {
	entry, _ := json.Marshal([]string{id, phase, at, previous})
	return op.Digest(entry)
}

// The local chain detects inconsistent entries. It does not authenticate the
// database or detect rollback of the entire file without an external anchor.
func checkJournal(ctx context.Context, db *sql.DB, required AuditCheckpoint) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := auditHead(ctx, tx, required); err != nil {
		return err
	}
	// A lost reservation must not allow another scope to take the resource.
	after := ""
	for {
		ids, err := pending(ctx, tx, after)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		for _, id := range ids {
			r, err := read(ctx, tx, id)
			if err != nil {
				return err
			}
			if err = current(ctx, tx, r); err != nil {
				return err
			}
			after = id
		}
	}
}
