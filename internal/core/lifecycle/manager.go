// Package lifecycle models a single profile's module registry in memory.
// Its control methods are for the trusted host only. The caller supplies
// a handler for a verified artifact. Only the isolated host owns processes.
package lifecycle

import (
	"slices"
	"sync"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

// Policy bounds RPCs and restarts per explicit enable cycle. A successful
// readiness response alone must not reset a crash loop's restart budget.
type Policy struct {
	CallTimeout, InitialBackoff, MaxBackoff time.Duration
	MaxRestarts                             uint8
}

type Health string

const (
	Stopped  Health = "stopped"
	Starting Health = "starting"
	Ready    Health = "ready"
	Degraded Health = "degraded"
	Stopping Health = "stopping"
)

// Status is a snapshot. Presence in the registry means installed. Generation
// zero means unconfigured. Enabled expresses intent independently of Health.
type Status struct {
	Version    string
	Generation uint64
	Enabled    bool
	Health     Health
	Failures   uint16
	RetryAfter time.Time
	Exhausted  bool
}

type slot struct {
	protocol manifest.Protocol
	spec     manifest.Manifest
	client   *rpc.Client
}

type entry struct {
	Status
	current, previous *slot
	busy              bool
}

type Manager struct {
	mu        sync.Mutex
	profile   string
	policy    Policy
	authorize rpc.Authorize
	entries   map[string]*entry
	order     []string
}

func New(profileID string, p Policy, authorize rpc.Authorize) (*Manager, error) {
	if !rpc.ValidID(profileID) || p.CallTimeout <= 0 || p.InitialBackoff <= 0 ||
		p.MaxBackoff < p.InitialBackoff || authorize == nil {
		return nil, rpc.Validation
	}
	return &Manager{profile: profileID, policy: p, authorize: authorize, entries: make(map[string]*entry)}, nil
}

func (m *Manager) Status(id string) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return Status{}, false
	}
	return e.Status, true
}

// Order returns a start plan. Stop in reverse order. Every transition
// rechecks its preconditions in case the plan changed in the meantime.
func (m *Manager) Order() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.order)
}

// Only publish a new graph after validating all affected edges. A nil
// replacement removes the node, which must have no remaining consumers.
func (m *Manager) plan(id string, replacement *slot) error {
	specs := make([]manifest.Manifest, 0, len(m.entries)+1)
	for key, e := range m.entries {
		if key != id {
			specs = append(specs, e.current.spec)
		}
	}
	if replacement != nil {
		specs = append(specs, replacement.spec)
	}
	order, err := manifest.Order(specs)
	if err != nil {
		return rpc.Conflict
	}
	m.order = order
	return nil
}

func (m *Manager) Install(v manifest.Verified, handler rpc.Module) error {
	return m.replace(v.Manifest().ModuleID, v, handler, true)
}

// Update and Rollback exchange disabled, stopped instances only. Configuration
// stays with the host. A failed validation leaves both slots intact.
func (m *Manager) Update(id string, v manifest.Verified, handler rpc.Module) error {
	return m.replace(id, v, handler, false)
}

func (m *Manager) replace(id string, v manifest.Verified, handler rpc.Module, install bool) error {
	spec := v.Manifest()
	if spec.ModuleID != id || spec.CompatibleV1() != nil {
		return rpc.Incompatible
	}
	client, err := rpc.NewClient(id, m.profile, handler, m.policy.CallTimeout, m.authorize)
	if err != nil {
		return err
	}
	next := &slot{protocol: v.Protocol(), spec: spec, client: client}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if install {
		if e != nil {
			return rpc.Conflict
		}
		e = &entry{Status: Status{Health: Stopped}}
	} else if !e.inactive() || e.Version == spec.Version {
		return rpc.Conflict
	}
	if err := m.plan(id, next); err != nil {
		return err
	}
	e.previous, e.current, e.Version = e.current, next, spec.Version
	m.entries[id] = e
	return nil
}

func (e *entry) inactive() bool {
	return e != nil && !e.busy && !e.Enabled && e.Health == Stopped
}

func (m *Manager) Rollback(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if !e.inactive() || e.previous == nil {
		return rpc.Conflict
	}
	if err := m.plan(id, e.previous); err != nil {
		return err
	}
	e.current, e.previous, e.Version = e.previous, nil, e.previous.spec.Version
	return nil
}

func (m *Manager) Uninstall(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.entries[id].inactive() {
		return rpc.Conflict
	}
	if err := m.plan(id, nil); err != nil {
		return err
	}
	delete(m.entries, id)
	return nil
}

// Configure pins an already validated configuration by generation. No
// configuration contents or persistent data are stored by the registry.
func (m *Manager) Configure(id string, generation uint64) error {
	if generation == 0 || generation > 1<<53-1 {
		return rpc.Validation
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if !e.inactive() || generation <= e.Generation {
		return rpc.Conflict
	}
	e.Generation = generation
	return nil
}

func (m *Manager) Enable(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if !e.inactive() || e.Generation == 0 {
		return rpc.Conflict
	}
	e.Enabled = true
	e.Failures, e.RetryAfter, e.Exhausted = 0, time.Time{}, false
	return nil
}

// Disable requires confirmed shutdown, even after a timeout.
func (m *Manager) Disable(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if e == nil || e.busy || !e.Enabled || e.Health != Stopped {
		return rpc.Conflict
	}
	e.Enabled = false
	return nil
}
