package lifecycle

import (
	"context"
	"slices"
	"time"

	"vpnguard/contracts/rpc"
)

type Call struct {
	ModuleID, OperationID, CorrelationID string
}

// Start admits a single attempt. The host schedules retries using RetryAfter.
// A degraded instance must first acknowledge Stop, even if Start timed out.
func (m *Manager) Start(ctx context.Context, call Call) error {
	return m.invoke(ctx, call, rpc.Start)
}

func (m *Manager) Check(ctx context.Context, call Call) error {
	return m.invoke(ctx, call, rpc.Health)
}

func (m *Manager) Stop(ctx context.Context, call Call) error {
	return m.invoke(ctx, call, rpc.Stop)
}

// Admission and completion hold the registry lock. Module hooks and session
// checks run outside it, so unrelated instances and status reads can proceed.
func (m *Manager) invoke(ctx context.Context, call Call, method rpc.Method) error {
	// Do not reveal whether an instance exists or is busy to a caller
	// lacking access. Dispatch checks rights again at the actual boundary.
	if !m.authorize(method, m.profile, call.ModuleID) {
		return rpc.Denied
	}
	m.mu.Lock()
	e := m.entries[call.ModuleID]
	if e == nil || !e.Enabled || e.busy {
		m.mu.Unlock()
		return rpc.Conflict
	}
	r := rpc.Request{APIVersion: e.current.protocol.API, ProfileID: m.profile, ModuleID: call.ModuleID,
		OperationID: call.OperationID, CorrelationID: call.CorrelationID, Generation: e.Generation}
	if err := r.Validate(); err != nil {
		m.mu.Unlock()
		return err
	}
	before := e.Health
	err := m.admit(e, method)
	m.mu.Unlock()
	if err != nil {
		return err
	}

	_, dispatched, err := e.current.client.Dispatch(ctx, method, r)
	m.mu.Lock()
	defer m.mu.Unlock()
	e.busy = false
	switch {
	case !dispatched:
		e.Health = before
	case method == rpc.Stop:
		e.Health = Stopped
		if err != nil {
			e.Health = Degraded
		}
	case err != nil:
		e.Health = Degraded
		m.failed(e)
	default:
		e.Health = Ready
		e.RetryAfter = time.Time{}
	}
	// A dependency may have failed while a hook was running. Invalidate
	// direct and transitive consumers in one topologically ordered pass.
	for _, id := range m.order {
		node := m.entries[id]
		if node.Health == Ready && !m.dependenciesReady(node) {
			node.Health = Degraded
		}
	}
	if err == nil && e.Health == Degraded {
		return rpc.Unavailable
	}
	return err
}

func (m *Manager) dependenciesReady(e *entry) bool {
	for _, id := range e.current.spec.Dependencies {
		if m.entries[id].Health != Ready {
			return false
		}
	}
	return true
}

func (m *Manager) admit(e *entry, method rpc.Method) error {
	switch method {
	case rpc.Start:
		if e.Health != Stopped {
			return rpc.Conflict
		}
		if e.Exhausted || time.Now().Before(e.RetryAfter) || !m.dependenciesReady(e) {
			return rpc.Unavailable
		}
		e.Health = Starting
	case rpc.Health:
		if e.Health != Ready {
			return rpc.Conflict
		}
	case rpc.Stop:
		if e.Health == Stopped {
			return rpc.Conflict
		}
		for _, other := range m.entries {
			if other.Health != Stopped && slices.Contains(other.current.spec.Dependencies, e.current.spec.ModuleID) {
				return rpc.Conflict
			}
		}
		e.Health = Stopping
	}
	e.busy = true
	return nil
}

func (m *Manager) failed(e *entry) {
	e.Failures++
	e.RetryAfter, e.Exhausted = m.policy.RestartAfter(e.Failures, time.Now())
}

// RestartAfter computes the next admission bound for an already validated
// policy. A durable host uses the same limit and saturation as the registry.
func (p Policy) RestartAfter(failures uint16, now time.Time) (time.Time, bool) {
	if failures == 0 {
		return time.Time{}, false
	}
	if failures > uint16(p.MaxRestarts) {
		return time.Time{}, true
	}
	delay := p.InitialBackoff
	for i := uint16(1); i < failures && delay < p.MaxBackoff; i++ {
		// Saturate before adding to avoid time.Duration overflow.
		delay += min(delay, p.MaxBackoff-delay)
	}
	return now.Add(delay), false
}
