// Package state tracks one object's five views in memory. It does not own
// durable revisions, perform read-back, or authorize callers.
package state

import (
	"errors"
	"sync"
	"time"
)

type Kind uint8

const (
	Desired Kind = iota + 1
	Applied
	Observed
	Runtime
	Recovery
	limit
)

var (
	ErrInvalid    = errors.New("invalid state record")
	ErrOwner      = errors.New("unexpected state owner")
	ErrStale      = errors.New("stale state")
	ErrConflict   = errors.New("conflicting state")
	ErrUnverified = errors.New("no matching fresh observation")
)

type Key struct{ Type, ID, Scope string }

type Version struct{ Revision, Generation uint64 }

// Digest is the normalized plan digest for Desired, Applied, and Observed.
// Runtime and Recovery instead reference their own immutable snapshots.
// An out-of-policy observation is retained for drift diagnostics.
type Record struct {
	Key               Key
	Kind              Kind
	Owner, Source     string
	Version           Version
	Recorded, Expires time.Time
	Digest            [32]byte
}

// Owners assigns a single trusted producer per view at construction time.
// The caller supplies its authenticated identity, never an identity from a request.
type Owners struct{ Desired, Applied, Observed, Runtime, Recovery string }

type Object struct {
	mu      sync.RWMutex
	key     Key
	owners  [limit]string
	records [limit]Record
}

func valid(s string) bool { return len(s) > 0 && len(s) <= 128 }

func New(key Key, owners Owners) (*Object, error) {
	if !valid(key.Type) || !valid(key.ID) || !valid(key.Scope) {
		return nil, ErrInvalid
	}
	o := &Object{key: key, owners: [limit]string{
		Desired: owners.Desired, Applied: owners.Applied, Observed: owners.Observed,
		Runtime: owners.Runtime, Recovery: owners.Recovery,
	}}
	for _, owner := range o.owners[Desired:] {
		if !valid(owner) {
			return nil, ErrInvalid
		}
	}
	if owners.Observed == owners.Applied {
		return nil, ErrInvalid
	}
	return o, nil
}

func (r Record) fresh(now time.Time) bool {
	return !now.Before(r.Recorded) && (r.Expires.IsZero() || now.Before(r.Expires))
}

// Publish never advances the target from an observation or a runtime report.
// Each successful update replaces exactly one record, under the same lock
// as its version and evidence checks. Only Desired starts a new generation.
func (o *Object) Publish(r Record, now time.Time) error {
	if r.Kind < Desired || r.Kind >= limit || r.Key != o.key || !valid(r.Source) || r.Version.Generation == 0 ||
		r.Recorded.IsZero() || now.IsZero() || r.Digest == ([32]byte{}) {
		return ErrInvalid
	}
	if r.Owner == "" || r.Owner != o.owners[r.Kind] {
		return ErrOwner
	}
	r.Recorded = r.Recorded.UTC()
	r.Expires = r.Expires.UTC()
	now = now.UTC()
	temporary := r.Kind == Observed || r.Kind == Runtime
	if temporary && !r.Expires.After(r.Recorded) || !temporary && !r.Expires.IsZero() {
		return ErrInvalid
	}
	if !r.fresh(now) {
		return ErrStale
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	target := o.records[Desired]
	old := o.records[r.Kind]
	if r.Kind == Desired {
		if r.Version.Generation < target.Version.Generation || r.Version.Revision < target.Version.Revision {
			return ErrStale
		}
	} else {
		if r.Version != target.Version || r.Recorded.Before(target.Recorded) {
			return ErrStale
		}
	}
	if r == old {
		return nil
	}
	if r.Recorded.Before(old.Recorded) {
		return ErrStale
	}
	if old.Version.Generation == r.Version.Generation &&
		(r.Kind == Desired || r.Kind == Applied || r.Recorded.Equal(old.Recorded)) {
		return ErrConflict
	}
	if r.Kind == Applied {
		seen := o.records[Observed]
		if r.Digest != target.Digest || seen.Version != r.Version || seen.Digest != r.Digest ||
			!seen.fresh(now) || r.Recorded.Before(seen.Recorded) {
			return ErrUnverified
		}
	}
	o.records[r.Kind] = r
	return nil
}

// Snapshot returns a coherent value copy, including the last Applied and
// Recovery records even when superseded. Current indicates version and
// freshness only. Equality with Desired is a separate policy decision.
type Snapshot struct {
	records [limit]Record
	now     time.Time
}

func (o *Object) Snapshot(now time.Time) Snapshot {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return Snapshot{records: o.records, now: now.UTC()}
}

func (s Snapshot) Get(k Kind) (record Record, current bool) {
	if k < Desired || k >= limit {
		return Record{}, false
	}
	r := s.records[k]
	return r, r.Kind == k && r.Version == s.records[Desired].Version && r.fresh(s.now)
}
