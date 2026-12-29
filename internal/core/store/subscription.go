package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"vpnguard/contracts/events"
	op "vpnguard/internal/core/operation"
)

var ErrReadDenied = errors.New("policy subscription denied")

// Subscription is constructed by the trusted host for one authenticated
// consumer. Allowed must check access to the profile, including configuration
// contents for a snapshot. It is never invoked under a database transaction.
type Subscription struct {
	Consumer, Profile string
	Limits            ReplayLimits
	Allowed           func(ctx context.Context, consumer, profile string, snapshot bool) bool
}

const subscriptionPrefix = "subscriber.policy:"

func (q Subscription) key() string { return subscriptionPrefix + q.Profile + ":" + q.Consumer }

// Validate names separately from the revision joins. A damaged mailbox key
// must not silently become a new consumer starting from zero after restore.
func validateStreams(ctx context.Context, db *sql.DB) error {
	// Two v1 IDs of at most 64 bytes, or one internal scope of at most 128.
	const longest = len(subscriptionPrefix) + 64 + 1 + 64
	rows, err := db.QueryContext(ctx, `SELECT substr(cast(stream AS blob),1,?) FROM streams WHERE stream!='policy'`, longest+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if scope, ok := strings.CutPrefix(name, ackPrefix); ok {
			if !(op.Key{Actor: "dispatcher", Scope: scope, Token: "ack"}).Valid() {
				return ErrIntegrity
			}
			continue
		}
		key, ok := strings.CutPrefix(name, subscriptionPrefix)
		profile, consumer, _ := strings.Cut(key, ":")
		if !ok || !events.ValidID(profile) || !events.ValidID(consumer) {
			return ErrIntegrity
		}
	}
	return rows.Err()
}

// Delivery has either an event or a replacement snapshot with a gap reason.
// A snapshot is one bounded configuration, separate from the event budget.
type Delivery struct {
	Event    *events.Policy
	Snapshot *PolicySnapshot
	Reason   ResyncReason
}

func (d Delivery) Position() events.Position {
	if d.Event != nil {
		return events.Position{ProfileID: d.Event.ProfileID, Sequence: d.Event.Sequence, EventID: d.Event.EventID}
	}
	if d.Snapshot != nil {
		return events.Position{ProfileID: d.Snapshot.Scope, Sequence: d.Snapshot.Watermark, EventID: d.Snapshot.EventID}
	}
	return events.Position{}
}

// DeliverNext delivers at most one item, using the immutable commit log as the
// shared backing for bounded logical queues. Cleaning the dispatcher's outbox
// cannot erase an independent subscriber's replay. Schedule one pump per key.
// The receiver supplies its own durable position and must return the new one
// only after committing its projection. Lost acknowledgements may cause repeats.
func (s *Store) DeliverNext(ctx context.Context, q Subscription, after events.Position, receive func(context.Context, Delivery) (events.Position, error)) (bool, error) {
	l := q.Limits
	if !events.ValidID(q.Consumer) || q.Profile != after.ProfileID || !after.Valid() || receive == nil || l.MaxEvents < 1 || l.MaxEvents > MaxBatch || l.MaxBytes < 1 || l.MaxAge <= 0 {
		return false, op.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if q.Allowed == nil || !q.Allowed(ctx, q.Consumer, q.Profile, false) {
		return false, ErrReadDenied
	}
	d, previous, err := s.pendingDelivery(ctx, q, after)
	if err != nil || d == (Delivery{}) {
		return false, err
	}
	expected := d.Position()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !q.Allowed(ctx, q.Consumer, q.Profile, d.Snapshot != nil) {
		return false, ErrReadDenied
	}
	ack, err := receive(ctx, d)
	if err != nil {
		return false, err
	}
	if ack != expected {
		return false, op.ErrConflict
	}
	if !q.Allowed(ctx, q.Consumer, q.Profile, d.Snapshot != nil) {
		return false, ErrReadDenied
	}
	// Compare-and-swap also fences a late callback after another pump advanced.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO streams(stream,watermark)
 SELECT ?,? WHERE ?=0 OR EXISTS (SELECT 1 FROM streams WHERE stream=? AND watermark=?)
 ON CONFLICT(stream) DO UPDATE SET watermark=excluded.watermark WHERE streams.watermark=?`,
		q.key(), ack.Sequence, previous, q.key(), previous, previous)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 1 {
		return false, op.ErrConflict
	}
	// A new mailbox must not consume space reserved for recovery.
	// Existing subscriptions may acknowledge even during backpressure.
	if previous == 0 {
		err = s.commitAdmission(ctx, tx)
	} else {
		err = tx.Commit()
	}
	return err == nil, err
}

func (s *Store) pendingDelivery(ctx context.Context, q Subscription, after events.Position) (Delivery, int64, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Delivery{}, 0, err
	}
	defer tx.Rollback()
	b, err := positions(ctx, tx, q.Profile)
	if err != nil {
		return Delivery{}, 0, err
	}
	// A compensation advances generation but not revision. Seek by the
	// generation of the receiver's verified commit, not by revision, or every
	// poll after a sequence of compensations walks that old history again.
	var cursor, generation int64
	err = tx.QueryRowContext(ctx, `SELECT
 coalesce((SELECT watermark FROM streams WHERE stream=?),0),
 coalesce((SELECT generation FROM operations WHERE id=? AND scope=?
  AND phase='committed' AND action='policy.apply' AND base_revision=?),0)`,
		q.key(), after.EventID, q.Profile, after.Sequence-1).Scan(&cursor, &generation)
	if err != nil {
		return Delivery{}, 0, err
	}
	if cursor < 0 || cursor > b.Watermark {
		return Delivery{}, 0, ErrIntegrity
	}
	gap := func(reason ResyncReason) (Delivery, int64, error) {
		snap, err := policySnapshot(ctx, tx, q.Profile, cursor, b.Watermark, b.Watermark)
		if err != nil {
			return Delivery{}, 0, err
		}
		return Delivery{Snapshot: &snap, Reason: reason}, cursor, nil
	}
	if after.Sequence < cursor || after.Sequence > b.Watermark || after.Sequence > cursor+1 {
		return gap(PositionGap)
	}
	if after.Sequence > 0 && generation == 0 {
		return gap(PositionGap)
	}
	if generation < after.Sequence || generation > events.MaxCounter {
		return Delivery{}, 0, ErrIntegrity
	}
	if after.Sequence == cursor+1 {
		// The receipt was lost. Replay the commit itself, including when
		// the consumer is one event ahead at the end of the stream.
		generation--
	}
	pending := b.Watermark - cursor
	if pending == 0 {
		return Delivery{}, cursor, nil
	}
	if pending > int64(q.Limits.MaxEvents) {
		return gap(EventLimit)
	}
	e, reason, err := s.readQueue(ctx, tx, q, cursor, generation, pending)
	if err != nil {
		return Delivery{}, 0, err
	}
	if reason != "" {
		return gap(reason)
	}
	return Delivery{Event: &e}, cursor, nil
}

// readQueue counts the exact encoded envelope bytes, not internal SQLite
// rows. Only the next envelope survives the read transaction.
func (s *Store) readQueue(ctx context.Context, tx *sql.Tx, q Subscription, cursor, afterGeneration, pending int64) (events.Policy, ResyncReason, error) {
	rows, err := tx.QueryContext(ctx, `SELECT o.id,o.base_revision,o.generation,r.created_utc
 FROM operations o JOIN revisions r ON r.scope=o.scope AND r.revision=o.base_revision+1
 WHERE o.scope=? AND o.generation>? AND o.phase='committed' AND o.action='policy.apply' AND o.base_revision>=?
 ORDER BY o.generation LIMIT ?`, q.Profile, afterGeneration, cursor, pending+1)
	if err != nil {
		return events.Policy{}, "", err
	}
	defer rows.Close()
	var first events.Policy
	var n int64
	now, left := s.now(), q.Limits.MaxBytes
	for rows.Next() {
		var id, ts string
		var base, gen int64
		if err := rows.Scan(&id, &base, &gen, &ts); err != nil {
			return events.Policy{}, "", err
		}
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || base != cursor+n || n >= pending {
			return events.Policy{}, "", ErrIntegrity
		}
		e := events.Policy{SchemaVersion: 1, Kind: "policy.committed", EventID: id, Producer: "core.policy", ProfileID: q.Profile,
			OperationID: id, Generation: gen, Revision: base + 1, Sequence: base + 1, Timestamp: at.UTC().Format(time.RFC3339), CorrelationID: id, CausationID: id, Classification: "restricted"}
		if e.Validate() != nil {
			return events.Policy{}, "", ErrIntegrity
		}
		if at.After(now) || at.Before(now.Add(-q.Limits.MaxAge)) {
			return events.Policy{}, AgeLimit, nil
		}
		data, err := json.Marshal(e)
		if err != nil {
			return events.Policy{}, "", err
		}
		left -= len(data)
		if left < 0 {
			return events.Policy{}, ByteLimit, nil
		}
		if n == 0 {
			first = e
		}
		n++
	}
	if err = rows.Err(); err != nil {
		return events.Policy{}, "", err
	}
	if n != pending {
		return events.Policy{}, "", ErrIntegrity
	}
	return first, "", nil
}
