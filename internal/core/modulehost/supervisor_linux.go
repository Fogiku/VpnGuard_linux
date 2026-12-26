package modulehost

import (
	"context"
	"slices"
	"sync"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/moduleipc"
)

// TrustSupervisor receives complete, ordered snapshots from the trusted
// host. The host supplies the authoritative revision again on each boot.
// It must use this supervisor for every launch in the same trust domain.
// UpdateTrust and Close wait for affected calls to unwind. Invoke them from
// the host control plane, outside authorization and delivery callbacks.
type TrustSupervisor struct {
	mu        sync.Mutex
	source    *signedSource
	revision  uint64
	keys      map[string]manifest.Key
	instances map[*Managed]struct{}
	starting  sync.WaitGroup
	closed    bool
	once      sync.Once
	closeErr  error
}

// NewTrustSupervisor uses volatile snapshots. For a persistent source and
// an independently provisioned checkpoint use OpenSignedTrust.
func NewTrustSupervisor(revision uint64, trust map[string]manifest.Key) (*TrustSupervisor, error) {
	if revision == 0 {
		return nil, rpc.Validation
	}
	return &TrustSupervisor{revision: revision, keys: copyKeys(trust), instances: make(map[*Managed]struct{})}, nil
}

func copyKeys(trust map[string]manifest.Key) map[string]manifest.Key {
	keys := make(map[string]manifest.Key, len(trust))
	for id, key := range trust {
		key.Public = slices.Clone(key.Public)
		keys[id] = key
	}
	return keys
}

func (s *TrustSupervisor) Revision() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revision
}

// Resume uses the current signing policy. No caller-supplied snapshot can
// override a revocation. Close each returned handle after normal Stop.
func (s *TrustSupervisor) Resume(ctx context.Context, dir, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call) (*Managed, error) {
	return s.ResumeWithIsolation(ctx, dir, profile, policy, allow, call, moduleipc.Isolation{})
}

func (s *TrustSupervisor) ResumeWithIsolation(ctx context.Context, dir, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call, isolation moduleipc.Isolation) (*Managed, error) {
	return s.resumeExpected(ctx, dir, profile, policy, allow, call, isolation, nil)
}

func (s *TrustSupervisor) resumeExpected(ctx context.Context, dir, profile string, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call, isolation moduleipc.Isolation, expected *Desired) (*Managed, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.source != nil {
		if err := s.Reload(); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	if s.closed || s.revision == 0 {
		s.mu.Unlock()
		return nil, rpc.Unavailable
	}
	keys := s.keys
	s.starting.Add(1)
	s.mu.Unlock()
	defer s.starting.Done()
	return resume(ctx, dir, keys, profile, policy, allow, call, isolation, s, expected)
}

// Loading and authorization may race an update. Recheck the sealed image
// with the latest keys and register it in the same critical section.
func (s *TrustSupervisor) register(m *Managed) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return rpc.Unavailable
	}
	if err := m.instance.installed.CheckTrust(s.keys); err != nil {
		return err
	}
	s.instances[m] = struct{}{}
	return nil
}

func (s *TrustSupervisor) unregister(m *Managed) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.instances, m)
}

// UpdateTrust accepts exactly the next revision, so a transient revocation
// cannot be skipped by a later grant. An empty set revokes all keys.
// Once published, cleanup errors never roll the revision back.
func (s *TrustSupervisor) UpdateTrust(revision uint64, trust map[string]manifest.Key) error {
	s.mu.Lock()
	if s.closed || s.revision == 0 {
		s.mu.Unlock()
		return rpc.Unavailable
	}
	if s.source != nil {
		s.mu.Unlock()
		return rpc.Denied
	}
	if revision == 0 || revision != s.revision+1 {
		s.mu.Unlock()
		return rpc.Conflict
	}
	s.revision, s.keys = revision, copyKeys(trust)
	revoked := s.fenceLocked()
	s.mu.Unlock()
	return reapRevoked(revoked)
}

// Fence every affected instance before waiting for any external call.
// Never take a managed slot lock or wait for a child under s.mu.
func (s *TrustSupervisor) fenceLocked() []*Managed {
	var revoked []*Managed
	for m := range s.instances {
		if err := m.fenceTrust(s.keys); err != nil {
			revoked = append(revoked, m)
		}
	}
	return revoked
}

// Close withdraws all trust, including for launches still in progress.
// It never requests a Stop handshake and waits for all slots to settle.
func (s *TrustSupervisor) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.keys = nil
		revoked := s.fenceLocked()
		s.mu.Unlock()
		s.closeErr = reapRevoked(revoked)
		s.starting.Wait()
	})
	return s.closeErr
}
