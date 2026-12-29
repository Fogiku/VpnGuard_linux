// Package netapi defines the v1 broker boundary. No command carries shell
// syntax, paths, or raw network settings. The executor must authenticate
// its peer and independently stage approved local objects before Check.
package netapi

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const Owner = "core.policy"
const maxCounter = 1<<53 - 1

type Phase string

const (
	Apply      Phase = "apply"
	Compensate Phase = "compensate"
)

var (
	ErrInvalid  = errors.New("invalid broker contract")
	ErrConflict = errors.New("broker reference mismatch")
	// ErrNoAttempt is affirmative evidence of absence for the authenticated
	// operation only. A timeout, mismatch or unreadable journal never implies it.
	ErrNoAttempt    = fmt.Errorf("%w: no durable attempt", ErrConflict)
	ErrTransport    = errors.New("broker response unavailable")
	ErrDenied       = errors.New("broker authority unavailable")
	ErrExpired      = errors.New("broker deadline expired")
	ErrIncompatible = errors.New("missing network capability")
	id              = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
	digest          = regexp.MustCompile("^[0-9a-f]{64}$")
)

// Command and Receipt match the broker objects in platform.schema.json.
type Command struct {
	Kind              string `json:"kind"`
	Version           uint64 `json:"schemaVersion"`
	OperationID       string `json:"operationId"`
	CorrelationID     string `json:"correlationId"`
	Owner             string `json:"owner"`
	Phase             Phase  `json:"phase"`
	Epoch             uint64 `json:"epoch"`
	Generation        uint64 `json:"generation"`
	PlanDigest        string `json:"planDigest"`
	ResourceSetDigest string `json:"resourceSetDigest"`
	Deadline          string `json:"deadline"`
}

type Receipt struct {
	Kind          string `json:"kind"`
	Version       uint64 `json:"schemaVersion"`
	OperationID   string `json:"operationId"`
	CorrelationID string `json:"correlationId"`
	Phase         Phase  `json:"phase"`
	Epoch         uint64 `json:"epoch"`
	PlanDigest    string `json:"planDigest"`
	Status        string `json:"status"`
	Error         string `json:"error,omitempty"`
}

// Broker is an isolated transport contract. An ambiguous call requires
// read-back before any retry. An executed receipt still needs verification.
type Broker interface {
	Execute(context.Context, Command) (Receipt, error)
	Inspect(context.Context, string, Phase) (Receipt, error)
}

func (q Command) Validate() error {
	deadline, err := time.Parse(time.RFC3339, q.Deadline)
	if err != nil || len(q.Deadline) != 20 || deadline.UTC().Format(time.RFC3339) != q.Deadline ||
		q.Kind != "broker.execute" || q.Version != 1 || !id.MatchString(q.OperationID) || !id.MatchString(q.CorrelationID) ||
		q.Owner != Owner || q.Phase != Apply && q.Phase != Compensate ||
		q.Epoch == 0 || q.Epoch > maxCounter || q.Generation == 0 || q.Generation > maxCounter ||
		!digest.MatchString(q.PlanDigest) || !digest.MatchString(q.ResourceSetDigest) {
		return ErrInvalid
	}
	return nil
}

// Validate checks correspondence, not success. Unknown and refused are
// valid replies. Never treat a nil validation error as a committed change.
func (r Receipt) Validate(q Command) error {
	if q.Validate() != nil || r.Kind != "broker.receipt" || r.Version != 1 {
		return ErrInvalid
	}
	if r.OperationID != q.OperationID || r.CorrelationID != q.CorrelationID || r.Phase != q.Phase ||
		r.Epoch != q.Epoch || r.PlanDigest != q.PlanDigest {
		return ErrConflict
	}
	switch r.Status {
	case "executed":
		if r.Error == "" {
			return nil
		}
	case "refused", "unknown":
		switch r.Error {
		case "denied", "stale_epoch", "validation", "conflict", "unavailable", "timeout", "incompatible":
			return nil
		}
	}
	return ErrInvalid
}

// Authority is supplied locally under the network domain's execution lock.
// Peer is authenticated independently of the untrusted Command.Owner.
type Authority struct {
	OperationID, CorrelationID string
	Peer                       string
	Enabled                    bool
	Epoch, Generation          uint64
	Supported                  Features
}

func (p Plan) Command(operation, correlation string, deadline time.Time) (Command, error) {
	q := Command{"broker.execute", 1, operation, correlation, Owner, p.phase, p.epoch, p.generation,
		hex.EncodeToString(p.hash[:]), hex.EncodeToString(p.resources[:]), deadline.UTC().Format(time.RFC3339)}
	if deadline.Unix() <= p.window.From || deadline.Unix() > p.window.Until || deadline.Nanosecond() != 0 || deadline.IsZero() || q.Validate() != nil {
		return Command{}, ErrInvalid
	}
	return q, nil
}

// Check is a pure preflight for an independently reconstructed plan.
// The future executor must also fence the OS writer, validate current
// resource observations and journal each attempt before making changes.
func (p Plan) Check(q Command, a Authority, now time.Time) error {
	if err := q.Validate(); err != nil {
		return err
	}
	if !a.Enabled || a.Peer != Owner || a.OperationID != q.OperationID || a.CorrelationID != q.CorrelationID || a.Epoch != q.Epoch || a.Generation != q.Generation {
		return ErrDenied
	}
	deadline, _ := time.Parse(time.RFC3339, q.Deadline)
	if now.IsZero() || now.Unix() < p.window.From || now.Unix() >= p.window.Until || !now.Before(deadline) {
		return ErrExpired
	}
	expected, err := p.Command(q.OperationID, q.CorrelationID, deadline)
	if err != nil || expected != q {
		return ErrConflict
	}
	if a.Supported&p.required != p.required {
		return ErrIncompatible
	}
	return nil
}
