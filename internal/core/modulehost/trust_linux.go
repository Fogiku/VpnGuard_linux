package modulehost

import (
	"context"
	"errors"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

// RevalidateTrust checks a single handle. For automatic delivery across
// launches use TrustSupervisor.UpdateTrust. Revocation is terminal even
// if a subsequent update re-enables the same signing key.
func (m *Managed) RevalidateTrust(trust map[string]manifest.Key) error {
	if m.lifetime.Err() != nil {
		return rpc.Unavailable
	}
	if err := m.fenceTrust(trust); err != nil {
		return errors.Join(err, reapRevoked([]*Managed{m}))
	}
	if m.lifetime.Err() != nil {
		return rpc.Unavailable
	}
	return nil
}

// Fence admissions before waiting on an in-flight call. Never ask
// untrusted code for a shutdown handshake.
func (m *Managed) fenceTrust(trust map[string]manifest.Key) error {
	err := m.instance.installed.CheckTrust(trust)
	if err != nil {
		m.end(err)
	}
	return err
}

// Terminate all untrusted processes before waiting for a canceled
// delivery to release its slot.
func reapRevoked(revoked []*Managed) error {
	var err error
	for _, m := range revoked {
		err = errors.Join(err, m.instance.process.Close())
	}
	for _, m := range revoked {
		err = errors.Join(err, m.Close())
	}
	return err
}

func (m *Managed) revoked() bool {
	return errors.Is(context.Cause(m.lifetime), manifest.ErrUntrusted)
}

// begin serializes the single process slot and connects in-flight reads,
// including the policy source, to the managed instance's lifetime.
func (m *Managed) begin(parent context.Context) (context.Context, func(), error) {
	if m.lifetime.Err() != nil {
		return nil, nil, rpc.Unavailable
	}
	if !m.mu.TryLock() {
		return nil, nil, rpc.Conflict
	}
	if m.closed || m.stopped || m.lifetime.Err() != nil {
		m.mu.Unlock()
		return nil, nil, rpc.Unavailable
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(m.lifetime, cancel)
	return ctx, func() {
		stop()
		cancel()
		m.mu.Unlock()
	}, nil
}
