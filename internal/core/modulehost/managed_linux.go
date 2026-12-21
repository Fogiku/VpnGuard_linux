package modulehost

import (
	"context"
	"errors"
	"sync"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/moduleipc"
)

// Managed owns both locks. Stop and Close are separate so a failed handshake
// never prevents the host from reaping the child and accounting for a crash.
type Managed struct {
	done                    chan struct{}
	mu                      sync.Mutex
	instance                *Instance
	intent                  *intentLock
	reserved                State
	closed, failed, stopped bool
	closeErr                error
}

// Resume uses the pilot's default launch policy. The signed package,
// permission checks and process creation remain the responsibility of Restore.
func Resume(ctx context.Context, dir string, trust map[string]manifest.Key, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call) (*Managed, error) {
	return ResumeWithIsolation(ctx, dir, trust, profile, policy, allow, call, moduleipc.Isolation{})
}

// ResumeWithIsolation makes at most one attempt. The host supplies trust,
// authorization and the live cgroup handle on each boot. A stored requirement
// cannot be relaxed by omitting the handle after a crash.
func ResumeWithIsolation(ctx context.Context, dir string, trust map[string]manifest.Key, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call, isolation moduleipc.Isolation) (*Managed, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if call.ModuleID != "probe" {
		return nil, rpc.Incompatible
	}
	if _, err := lifecycle.New(profile, policy, allow); err != nil {
		return nil, err
	}
	l, err := lockIntent(dir)
	if err != nil {
		return nil, err
	}
	owned := false
	defer func() {
		if !owned {
			l.Close()
		}
	}()
	s, err := l.read()
	if err != nil {
		return nil, err
	}
	if s.Desired.Profile != profile {
		return nil, rpc.Conflict
	}
	if s.Desired.Enabled {
		req := rpc.Request{APIVersion: 1, ModuleID: call.ModuleID, ProfileID: profile, OperationID: call.OperationID, CorrelationID: call.CorrelationID, Generation: s.Desired.Generation}
		if err := req.Validate(); err != nil {
			return nil, err
		}
		if !allow(rpc.Start, profile, call.ModuleID) || !allow(rpc.Health, profile, call.ModuleID) {
			return nil, rpc.Denied
		}
		if s.RequireNamespaces && !isolation.RequireNamespaces {
			return nil, rpc.Denied
		}
		if (s.RequireCgroup || isolation.RequireCgroup) && isolation.Cgroup == nil {
			return nil, rpc.Denied
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !s.Running {
			s.RequireNamespaces = isolation.RequireNamespaces
		}
		if err := l.reserve(&s, policy, isolation.Cgroup != nil, time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	i, err := RestoreWithIsolation(ctx, dir, trust, s.Desired, policy, allow, call, isolation)
	if err != nil {
		if s.Running {
			err = errors.Join(err, l.finish(s, true, time.Now().UTC()))
		}
		return nil, err
	}
	owned = true
	return &Managed{done: make(chan struct{}), instance: i, intent: l, reserved: s}, nil
}

func (l *intentLock) reserve(s *State, p lifecycle.Policy, requireCgroup bool, now time.Time) error {
	if s.Running {
		// Only an abandoned reservation can survive acquiring the lock.
		// Delay from discovery, since the actual crash time is unknown.
		if err := l.finish(*s, true, now); err != nil {
			return err
		}
		if s.Failures == uint16(s.Policy.MaxRestarts) {
			return ErrExhausted
		}
		return ErrBackoff
	}
	if s.Policy != (lifecycle.Policy{}) && s.Policy != p {
		return rpc.Conflict
	}
	if s.Exhausted {
		return ErrExhausted
	}
	if now.Before(s.RetryAfter) {
		return ErrBackoff
	}
	s.Policy, s.RequireCgroup, s.Running, s.RetryAfter = p, requireCgroup, true, time.Time{}
	return l.write(*s)
}

func (l *intentLock) finish(s State, failed bool, now time.Time) error {
	s.Running = false
	if failed {
		s.Failures++
		s.RetryAfter, s.Exhausted = s.Policy.RestartAfter(s.Failures, now)
	}
	return l.write(s)
}

func (m *Managed) Status() lifecycle.Status {
	st := m.instance.Status()
	st.Failures += m.reserved.Failures
	// The durable delay starts after Close, once the process is reaped.
	// An in-memory estimate from a fresh lifecycle registry is not binding.
	st.RetryAfter = time.Time{}
	st.Exhausted = st.Failures > uint16(m.reserved.Policy.MaxRestarts)
	return st
}

func (m *Managed) Check(ctx context.Context, call lifecycle.Call) error {
	if !m.mu.TryLock() {
		return rpc.Conflict
	}
	defer m.mu.Unlock()
	if m.closed {
		return rpc.Unavailable
	}
	err := m.instance.Check(ctx, call)
	if err != nil && m.instance.Status().Health == lifecycle.Degraded {
		m.failed = true
	}
	return err
}

func (m *Managed) Stop(ctx context.Context, call lifecycle.Call) error {
	if !m.mu.TryLock() {
		return rpc.Conflict
	}
	defer m.mu.Unlock()
	if m.closed {
		return rpc.Unavailable
	}
	err := m.instance.Stop(ctx, call)
	if err == nil {
		m.stopped = true
	} else if m.instance.Status().Health == lifecycle.Degraded {
		m.failed = true
	}
	return err
}

func (m *Managed) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return m.closeErr
	}
	m.closed = true
	if m.done != nil {
		close(m.done)
	}
	err := m.instance.Close()
	if m.reserved.Running {
		err = errors.Join(err, m.intent.finish(m.reserved, m.failed || !m.stopped || err != nil, time.Now().UTC()))
	}
	m.closeErr = errors.Join(err, m.intent.Close())
	return m.closeErr
}
