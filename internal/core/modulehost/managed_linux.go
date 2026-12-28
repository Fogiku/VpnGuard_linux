package modulehost

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/moduleipc"
)

// Managed owns both locks. Stop and Close are separate so a failed handshake
// never prevents the host from reaping the child and accounting for a crash.
type Managed struct {
	lifetime        context.Context
	end             context.CancelCauseFunc
	mu              sync.Mutex
	instance        *Instance
	supervisor      *TrustSupervisor
	intent          *intentLock
	reserved        State
	closed, stopped bool
	failed          atomic.Bool
	closeErr        error
}

// Resume uses a one-time signing policy and the pilot's default isolation.
// Use TrustSupervisor.Resume for automatic delivery of subsequent changes.
func Resume(ctx context.Context, dir string, trust map[string]manifest.Key, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call) (*Managed, error) {
	return ResumeWithIsolation(ctx, dir, trust, profile, policy, allow, call, moduleipc.Isolation{})
}

// ResumeWithIsolation makes at most one attempt. The host supplies trust,
// authorization and the live cgroup handle on each boot. A stored requirement
// cannot be relaxed by omitting the handle after a crash.
func ResumeWithIsolation(ctx context.Context, dir string, trust map[string]manifest.Key, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call, isolation moduleipc.Isolation) (*Managed, error) {
	return resume(ctx, dir, trust, profile, policy, allow, call, isolation, nil, nil)
}

// Keep discovery and the locked launch check on the same admission policy.
func (s State) checkLaunch(call lifecycle.Call, allow rpc.Authorize, isolation moduleipc.Isolation) error {
	req := rpc.Request{APIVersion: 1, ModuleID: call.ModuleID, ProfileID: s.Desired.Profile, OperationID: call.OperationID, CorrelationID: call.CorrelationID, Generation: s.Desired.Generation}
	if err := req.Validate(); err != nil {
		return err
	}
	if !allow(rpc.Start, s.Desired.Profile, call.ModuleID) || !allow(rpc.Health, s.Desired.Profile, call.ModuleID) {
		return rpc.Denied
	}
	if isolation.CheckFilesystem() != nil || s.FilesystemUID != 0 &&
		(s.FilesystemUID != isolation.FilesystemUID || s.FilesystemGID != isolation.FilesystemGID) {
		return rpc.Denied
	}
	if s.PermanentName != "" && s.PermanentName != isolation.PermanentName {
		return rpc.Denied
	}
	if s.RequireNamespaces && !isolation.RequireNamespaces {
		return rpc.Denied
	}
	if s.RequireCgroup && isolation.Cgroup == nil ||
		s.MaxTasks != 0 && (isolation.MaxTasks == 0 || isolation.MaxTasks > s.MaxTasks) ||
		isolation.CheckTasks() != nil {
		return rpc.Denied
	}
	return nil
}

func resume(ctx context.Context, dir string, trust map[string]manifest.Key, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call, isolation moduleipc.Isolation, supervisor *TrustSupervisor, expected *Desired) (*Managed, error) {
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
	// A discovered dependency graph may only start the exact enrollment
	// it verified. Compare while holding the intent lock, before reserving
	// an attempt or launching any executable.
	if s.Desired.Profile != profile || expected != nil && s.Desired != *expected {
		return nil, rpc.Conflict
	}
	beforeAttempt := s
	if s.Desired.Enabled {
		if err := s.checkLaunch(call, allow, isolation); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !s.Running {
			s.RequireNamespaces = isolation.RequireNamespaces
			s.MaxTasks = isolation.MaxTasks
			s.PermanentName = isolation.PermanentName
			s.FilesystemUID, s.FilesystemGID = isolation.FilesystemUID, isolation.FilesystemGID
		}
		if err := l.reserve(&s, policy, isolation.Cgroup != nil, time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	lifetime, end := context.WithCancelCause(context.Background())
	guard := func(method rpc.Method, profile, id string) bool {
		return lifetime.Err() == nil && allow(method, profile, id) && lifetime.Err() == nil
	}
	i, err := prepare(ctx, dir, trust, s.Desired, policy, guard, call, isolation)
	m := &Managed{lifetime: lifetime, end: end, instance: i, intent: l, reserved: s, supervisor: supervisor}
	if err == nil && supervisor != nil {
		if err = supervisor.register(m); err != nil {
			err = errors.Join(err, i.Close())
		}
	}
	if err != nil {
		end(err)
		if s.Running {
			if i != nil || errors.Is(err, manifest.ErrUntrusted) || errors.Is(err, rpc.Denied) {
				// Trust, isolation or supervisor admission failed before launch.
				// Restore the exact previous budget.
				err = errors.Join(err, l.write(beforeAttempt))
			} else {
				err = errors.Join(err, l.finish(s, true, time.Now().UTC()))
			}
		}
		return nil, err
	}
	owned = true
	// From registration onward an update can cancel activation and reap
	// the process, just as it can cancel any other managed call.
	ctx, release, err := m.begin(ctx)
	if err == nil {
		err = i.activate(ctx, s.Desired, call)
		if err != nil && !m.revoked() {
			m.failed.Store(true)
		}
		release()
	}
	if m.revoked() {
		err = manifest.ErrUntrusted
	}
	if err != nil {
		return nil, errors.Join(err, m.Close())
	}
	return m, nil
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
	if m.revoked() {
		// In-flight cancellation may have degraded the live registry.
		// Only failures recorded before revocation count toward retries.
		st.Failures = 0
		if m.failed.Load() {
			st.Failures = 1
		}
		if st.Health != lifecycle.Stopped {
			st.Health = lifecycle.Degraded
		}
	}
	st.Failures += m.reserved.Failures
	// The durable delay starts after Close, once the process is reaped.
	// An in-memory estimate from a fresh lifecycle registry is not binding.
	st.RetryAfter = time.Time{}
	st.Exhausted = st.Failures > uint16(m.reserved.Policy.MaxRestarts)
	return st
}

func (m *Managed) Check(ctx context.Context, call lifecycle.Call) error {
	ctx, release, err := m.begin(ctx)
	if err != nil {
		return err
	}
	defer release()
	err = m.instance.Check(ctx, call)
	if m.revoked() {
		return manifest.ErrUntrusted
	}
	if err != nil && m.instance.Status().Health == lifecycle.Degraded {
		m.failed.Store(true)
	}
	return err
}

func (m *Managed) Stop(ctx context.Context, call lifecycle.Call) error {
	ctx, release, err := m.begin(ctx)
	if err != nil {
		return err
	}
	defer release()
	err = m.instance.Stop(ctx, call)
	if m.revoked() {
		return manifest.ErrUntrusted
	}
	if err == nil {
		m.stopped = true
	} else if m.instance.Status().Health == lifecycle.Degraded {
		m.failed.Store(true)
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
	m.end(nil)
	err := m.instance.Close()
	if m.reserved.Running {
		err = errors.Join(err, m.intent.finish(m.reserved, m.failed.Load() || (!m.stopped && !m.revoked()) || err != nil, time.Now().UTC()))
	}
	m.closeErr = errors.Join(err, m.intent.Close())
	if m.supervisor != nil {
		m.supervisor.unregister(m)
		m.supervisor = nil
	}
	return m.closeErr
}
