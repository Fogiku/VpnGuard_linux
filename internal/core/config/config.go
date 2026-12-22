// Package config models one profile's configuration in memory. It never
// executes changes, authenticates callers or writes durable checkpoints.
package config

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Same counter range as the draft policy API.
	maxRevision  = 1<<53 - 1
	historyLimit = 128
)

var (
	ErrInvalid    = errors.New("invalid configuration or metadata")
	ErrVersion    = errors.New("unsupported configuration schema")
	ErrConflict   = errors.New("revision, candidate or pending change conflict")
	ErrUnchanged  = errors.New("no configuration changes")
	ErrUnverified = errors.New("configuration read-back differs")
)

// Settings is the value-only v1 test schema for a bounded probe pool.
// It is independent of the live agent's settings.
type Settings struct {
	Schema    uint16
	Parallel  uint16
	TimeoutMS uint32
}

func (s Settings) validate() error {
	if s.Schema != 1 {
		return ErrVersion
	}
	if s.Parallel < 1 || s.Parallel > 64 || s.TimeoutMS < 1 || s.TimeoutMS > 60000 {
		return ErrInvalid
	}
	return nil
}

type Revision struct {
	Number   uint64
	Settings Settings
}

type Request struct {
	ExpectedRevision uint64
	Settings         Settings
	Reason           string
}

type Plan struct {
	Scope  string
	Base   Revision
	Next   Settings
	Digest [32]byte
}

type Difference struct {
	Field         string
	Before, After uint32
}

func (p Plan) Diff() []Difference {
	var diff []Difference
	if old := p.Base.Settings.Parallel; old != p.Next.Parallel {
		diff = append(diff, Difference{"parallel", uint32(old), uint32(p.Next.Parallel)})
	}
	if old := p.Base.Settings.TimeoutMS; old != p.Next.TimeoutMS {
		diff = append(diff, Difference{"timeoutMs", old, p.Next.TimeoutMS})
	}
	return diff
}

type Change struct {
	Plan          Plan
	Actor, Reason string
}

type Entry struct {
	Change       Change
	Revision     uint64
	CommittedUTC time.Time
}

// Ticket identifies a single attempt, even if an aborted plan is retried.
// The caller cannot modify the stored change through the ticket.
type Ticket struct{ change *Change }

type Manager struct {
	mu      sync.RWMutex
	scope   string
	active  Revision
	pending *Change
	history []Entry
}

func New(scope string, active Revision) (*Manager, error) {
	if len(scope) == 0 || len(scope) > 64 || active.Number > maxRevision {
		return nil, ErrInvalid
	}
	for _, c := range scope {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return nil, ErrInvalid
		}
	}
	if err := active.Settings.validate(); err != nil {
		return nil, err
	}
	return &Manager{scope: scope, active: active}, nil
}

// plan requires the manager lock. The digest binds a candidate to a scope,
// base revision and schema, independently of audit fields or attempt ID.
func (m *Manager) plan(r Request) (Plan, error) {
	if err := r.Settings.validate(); err != nil {
		return Plan{}, err
	}
	if m.scope == "" || !validText(r.Reason, 512) {
		return Plan{}, ErrInvalid
	}
	if m.pending != nil || m.active.Number != r.ExpectedRevision || m.active.Number == maxRevision {
		return Plan{}, ErrConflict
	}
	if m.active.Settings == r.Settings {
		return Plan{}, ErrUnchanged
	}
	// The scope alphabet excludes the separator. Encode numbers in decimal.
	data := []byte("probe-pool/v1:" + m.scope + ":")
	data = strconv.AppendUint(data, r.ExpectedRevision, 10)
	data = strconv.AppendUint(append(data, ':'), uint64(r.Settings.Parallel), 10)
	data = strconv.AppendUint(append(data, ':'), uint64(r.Settings.TimeoutMS), 10)
	return Plan{m.scope, m.active, r.Settings, sha256.Sum256(data)}, nil
}

func validText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) != "" &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

func (m *Manager) Preview(r Request) (Plan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.plan(r)
}

// Begin recomputes the plan under the write lock. Actor must come from the
// authenticated context of the caller, not from the submitted configuration.
func (m *Manager) Begin(actor string, r Request, digest [32]byte) (Ticket, error) {
	if !validText(actor, 128) {
		return Ticket{}, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.plan(r)
	if err != nil {
		return Ticket{}, err
	}
	if p.Digest != digest {
		return Ticket{}, ErrConflict
	}
	m.pending = &Change{p, strings.Clone(actor), strings.Clone(r.Reason)}
	return Ticket{m.pending}, nil
}

// Commit requires a read-back supplied by the operation owner. No network
// verification or claim of durability is implied by matching these values.
func (m *Manager) Commit(t Ticket, observed Settings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.change == nil || t.change != m.pending {
		return ErrConflict
	}
	if observed != m.pending.Plan.Next {
		return ErrUnverified
	}
	m.active = Revision{m.active.Number + 1, observed}
	if len(m.history) == historyLimit {
		m.history = slices.Delete(m.history, 0, 1)
	}
	m.history = append(m.history, Entry{*m.pending, m.active.Number, time.Now().UTC()})
	m.pending = nil
	return nil
}

// Abort releases a reservation only after the previous settings are observed.
// Unknown or mixed outcomes leave the profile blocked for reconciliation.
func (m *Manager) Abort(t Ticket, observed Settings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.change == nil || t.change != m.pending {
		return ErrConflict
	}
	if observed != m.active.Settings {
		return ErrUnverified
	}
	m.pending = nil
	return nil
}

func (m *Manager) Snapshot() (Revision, *Change) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pending == nil {
		return m.active, nil
	}
	copy := *m.pending
	return m.active, &copy
}

func (m *Manager) History() []Entry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.history)
}
