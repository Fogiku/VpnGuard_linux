// Package operation defines transitions for one policy.apply command.
// The caller authenticates the actor, compiles canonical, secret-free inputs,
// and durably commits each transition before acting on its result.
package operation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalid  = errors.New("invalid policy operation")
	ErrConflict = errors.New("operation conflicts with existing state")
	ErrExpired  = errors.New("operation deadline reached")
)

type Phase string

const (
	Accepted     Phase = "accepted"
	Applying     Phase = "applying"
	Verifying    Phase = "verifying"
	Compensating Phase = "compensating"
	Recovery     Phase = "recovery_required"
	Committed    Phase = "committed"
	Compensated  Phase = "compensated"
)

type Key struct{ Actor, Scope, Token string }

type Request struct {
	Key
	Base      int64
	Candidate []byte
	Deadline  time.Time
	Reason    string `json:"reason,omitempty"` // Optional for pre-workflow checkpoints.
}

// Plan contains the actual immutable inputs needed after a restart.
// Digests alone cannot reconstruct an interrupted operation.
type Plan struct {
	Generation, Epoch int64
	Previous, Target  []byte
	Resources         []string
}

type Record struct {
	ID                 string
	Request            Request
	Plan               Plan
	Phase              Phase
	Updated            time.Time
	Claimed, Cancelled bool
}

type Evidence struct {
	ID                string
	Generation, Epoch int64
	Digest            string
	Recorded, Expires time.Time
	// A trusted independent reader must verify ownership, paths, management
	// access and that no old writer can still execute a delayed effect.
	Fenced, Verified bool
}

type Action uint8

const (
	Claim Action = iota + 1
	Verify
	Cancel
	Resolve
)

func Digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (q Request) Intent() string {
	b, _ := json.Marshal([]any{"policy.apply", q.Scope, q.Base, Digest(q.Candidate)})
	return Digest(b)
}

func valid(s string) bool {
	return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (k Key) Valid() bool        { return valid(k.Actor) && valid(k.Scope) && valid(k.Token) }
func bounded(b []byte) bool      { return len(b) > 0 && len(b) <= 64<<10 }
func validTime(t time.Time) bool { return !t.IsZero() && t.Year() > 0 && t.Year() <= 9999 }

func New(id string, q Request, p Plan, now time.Time) (Record, error) {
	q.Deadline = q.Deadline.UTC()
	// Every new operation must leave room for the return generation on rollback.
	if len(q.Reason) > 512 || !utf8.ValidString(q.Reason) || strings.IndexFunc(q.Reason, unicode.IsControl) >= 0 ||
		!valid(id) || !q.Key.Valid() || q.Base < 0 || q.Base >= 1<<53-1 || !bounded(q.Candidate) ||
		!validTime(q.Deadline) || !validTime(now.UTC()) || p.Generation <= 0 || p.Generation == math.MaxInt64 || p.Epoch <= 0 ||
		!bounded(p.Previous) || !bounded(p.Target) || slices.Equal(p.Previous, p.Target) || len(p.Resources) == 0 || len(p.Resources) > 32 {
		return Record{}, ErrInvalid
	}
	if !now.Before(q.Deadline) {
		return Record{}, ErrExpired
	}
	p.Resources = slices.Clone(p.Resources)
	slices.Sort(p.Resources)
	for i, s := range p.Resources {
		if !valid(s) || i > 0 && p.Resources[i-1] == s {
			return Record{}, ErrInvalid
		}
	}
	q.Candidate = slices.Clone(q.Candidate)
	p.Previous = slices.Clone(p.Previous)
	p.Target = slices.Clone(p.Target)
	return Record{ID: id, Request: q, Plan: p, Phase: Accepted, Updated: now.UTC()}, nil
}

func (r Record) Terminal() bool { return r.Phase == Committed || r.Phase == Compensated }

// Next is pure. A caller must serialize transitions against the current
// durable record. Only a successful Claim transaction authorizes dispatch.
func (r Record) Next(action Action, fact Evidence, now time.Time) (Record, error) {
	now = now.UTC()
	if !validTime(now) || now.Before(r.Updated) || r.ID == "" {
		return Record{}, ErrInvalid
	}
	if r.Terminal() {
		if action == Resolve || action == Cancel {
			return r, nil
		}
		return Record{}, ErrConflict
	}
	switch action {
	case Claim:
		if r.Phase != Accepted || r.Cancelled || r.Claimed {
			return Record{}, ErrConflict
		}
		if !now.Before(r.Request.Deadline) {
			return Record{}, ErrExpired
		}
		r.Phase, r.Claimed = Applying, true
	case Verify:
		if r.Phase != Applying {
			return Record{}, ErrConflict
		}
		r.Phase = Verifying
	case Cancel:
		if r.Cancelled {
			return r, nil
		}
		r.Cancelled = true
		if r.Claimed {
			r.Phase = Compensating
		} else {
			r.Phase = Compensated
		}
	case Resolve:
		fresh := fact.ID == r.ID && fact.Generation == r.Plan.Generation && fact.Epoch == r.Plan.Epoch &&
			fact.Fenced && fact.Verified && fact.Recorded.After(r.Updated) && !fact.Recorded.After(now) && now.Before(fact.Expires)
		switch {
		case fresh && fact.Digest == Digest(r.Plan.Previous):
			r.Phase = Compensated
		case fresh && r.Claimed && !r.Cancelled && now.Before(r.Request.Deadline) && fact.Digest == Digest(r.Plan.Target):
			r.Phase = Committed
		default:
			r.Phase = Recovery
		}
	default:
		return Record{}, ErrInvalid
	}
	r.Updated = now
	return r, nil
}
