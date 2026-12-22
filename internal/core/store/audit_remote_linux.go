package store

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	op "vpnguard/internal/core/operation"
)

const maxAuditLinks = 16

// AuditLink contains the inputs required to verify one existing chain link.
// Result can include an operator identity. Only send links to an authorized
// recipient over an authenticated private channel. Never log the payload.
type AuditLink struct {
	Sequence                         int64
	ID, Result, At, Previous, Digest string
}

// Reject unknown results before publication. In particular do not forward
// arbitrary data from a damaged result column as an operator record.
func (l AuditLink) valid() bool {
	if !(op.Key{Actor: "audit", Scope: "journal", Token: l.ID}).Valid() || !utf8.ValidString(l.Result) || len(l.Result) > 4096 {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, l.At)
	if err != nil || stamp(at) != l.At {
		return false
	}
	switch op.Phase(l.Result) {
	case op.Accepted, op.Applying, op.Verifying, op.Compensating, op.Recovery, op.Committed, op.Compensated:
		return true
	}
	payload, ok := strings.CutPrefix(l.Result, reviewPrefix)
	var e OperatorEntry
	if !ok || json.Unmarshal([]byte(payload), &e) != nil || e.ID != l.ID || stamp(e.At) != l.At ||
		!(op.Key{Actor: e.Actor, Scope: e.Scope, Token: e.ID}).Valid() || e.GrantRevision == 0 {
		return false
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(canonical, []byte(payload)) {
		return false
	}
	switch e.Action {
	case "request_cancel":
		return e.Phase == op.Compensating
	case "confirm_previous":
		return e.Phase == op.Compensated
	case "confirm_target":
		return e.Phase == op.Committed
	}
	return false
}

func verifyAuditLinks(previous AuditCheckpoint, links []AuditLink) (AuditCheckpoint, error) {
	if previous.Sequence <= 0 || len(links) == 0 || len(links) > maxAuditLinks {
		return AuditCheckpoint{}, ErrIntegrity
	}
	for _, l := range links {
		if l.Sequence <= 0 || l.Sequence != previous.Sequence+1 || l.Previous != previous.Digest || !l.valid() ||
			l.Digest != auditDigest(l.ID, l.Result, l.At, l.Previous) {
			return AuditCheckpoint{}, ErrIntegrity
		}
		previous = AuditCheckpoint{Sequence: l.Sequence, Digest: l.Digest}
	}
	return previous, nil
}

// AuditPage reads a bounded continuation toward a head already verified by
// NextAuditCheckpoint. No SQLite transaction remains open during delivery.
func (s *Store) AuditPage(ctx context.Context, previous, through AuditCheckpoint) ([]AuditLink, AuditCheckpoint, error) {
	if previous.Sequence <= 0 || through.Sequence <= previous.Sequence {
		return nil, AuditCheckpoint{}, ErrIntegrity
	}
	rows, err := s.db.QueryContext(ctx, "SELECT sequence,operation_id,result,recorded_utc,previous_hash,digest FROM audit WHERE sequence>? AND sequence<=? ORDER BY sequence LIMIT ?", previous.Sequence, through.Sequence, maxAuditLinks)
	if err != nil {
		return nil, AuditCheckpoint{}, err
	}
	defer rows.Close()
	var links []AuditLink
	for rows.Next() {
		var l AuditLink
		if err := rows.Scan(&l.Sequence, &l.ID, &l.Result, &l.At, &l.Previous, &l.Digest); err != nil {
			return nil, AuditCheckpoint{}, err
		}
		links = append(links, l)
	}
	if err := rows.Err(); err != nil {
		return nil, AuditCheckpoint{}, err
	}
	next, err := verifyAuditLinks(previous, links)
	if err != nil || next.Sequence == through.Sequence && next != through || next.Sequence < through.Sequence && len(links) < maxAuditLinks {
		return nil, AuditCheckpoint{}, ErrIntegrity
	}
	return links, next, nil
}

// AcceptAuditPage is for an authenticated sender bound to this installation.
// It never enrolls. Recompute every link before attempting the durable CAS.
func (a AuditReceiver) AcceptAuditPage(ctx context.Context, previous AuditCheckpoint, links []AuditLink) (AuditCheckpoint, error) {
	next, err := verifyAuditLinks(previous, links)
	if err != nil {
		return AuditCheckpoint{}, err
	}
	return a.save(ctx, "", previous, next)
}
