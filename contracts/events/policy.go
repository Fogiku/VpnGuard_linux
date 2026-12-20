// Package events defines the public v1 policy notification and receiver position.
// A stream is scoped to one producer, kind and profile. No global order is implied.
package events

import (
	"errors"
	"regexp"
	"time"
)

const MaxCounter = 1<<53 - 1

var (
	id         = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
	ErrInvalid = errors.New("invalid policy notification")
	ErrGap     = errors.New("policy snapshot required")
)

func ValidID(s string) bool { return id.MatchString(s) }

// Policy matches docs/core-v2/contracts/policy.schema.json. The local pilot has
// one command per operation, so the operation ID also identifies its root cause.
type Policy struct {
	SchemaVersion  int    `json:"schemaVersion"`
	Kind           string `json:"kind"`
	EventID        string `json:"eventId"`
	Producer       string `json:"producer"`
	ProfileID      string `json:"profileId"`
	OperationID    string `json:"operationId"`
	Generation     int64  `json:"generation"`
	Revision       int64  `json:"revision"`
	Sequence       int64  `json:"sequence"`
	Timestamp      string `json:"timestamp"`
	CorrelationID  string `json:"correlationId"`
	CausationID    string `json:"causationId"`
	Classification string `json:"classification"`
}

func (p Policy) Validate() error {
	t, err := time.Parse(time.RFC3339, p.Timestamp)
	if err != nil || t.IsZero() || t.Year() < 1 || t.UTC().Format(time.RFC3339) != p.Timestamp ||
		p.SchemaVersion != 1 || p.Kind != "policy.committed" || p.Producer != "core.policy" || p.Classification != "restricted" ||
		!ValidID(p.ProfileID) || !ValidID(p.EventID) || !ValidID(p.OperationID) || !ValidID(p.CorrelationID) || !ValidID(p.CausationID) ||
		p.Generation < 1 || p.Generation > MaxCounter || p.Revision < 1 || p.Revision > MaxCounter || p.Sequence != p.Revision {
		return ErrInvalid
	}
	return nil
}

// Position must be persisted atomically with the consumer's projection.
// A repeat of the last delivery is acknowledged without running its effect.
type Position struct {
	ProfileID string
	Sequence  int64
	EventID   string
}

func (p Position) Valid() bool {
	return ValidID(p.ProfileID) && (p.Sequence == 0 && p.EventID == "" || p.Sequence > 0 && p.Sequence <= MaxCounter && ValidID(p.EventID))
}

func (p Position) Advance(e Policy) (next Position, apply bool, err error) {
	if !p.Valid() || e.Validate() != nil || p.ProfileID != e.ProfileID {
		return p, false, ErrInvalid
	}
	n := Position{e.ProfileID, e.Sequence, e.EventID}
	if n == p {
		return p, false, nil
	}
	if n.Sequence != p.Sequence+1 || p.EventID == n.EventID {
		return p, false, ErrGap
	}
	return n, true, nil
}
