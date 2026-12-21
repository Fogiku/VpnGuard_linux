package modulehost

import (
	"context"
	"errors"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

// RevalidateTrust is called by the trusted supervisor on each change of
// the key policy. The supervisor must also supply the current trust map
// on every future Resume. Revocation is terminal for this handle, even
// if a subsequent update re-enables the same signing key.
func (m *Managed) RevalidateTrust(trust map[string]manifest.Key) error {
	if m.lifetime.Err() != nil {
		return rpc.Unavailable
	}
	if err := m.instance.installed.CheckTrust(trust); err != nil {
		// Fence admissions before waiting on an in-flight call. Never ask
		// untrusted code for a shutdown handshake or let it delay cleanup
		// while a source is still unwinding a canceled delivery.
		m.end(err)
		killErr := m.instance.process.Close()
		return errors.Join(err, killErr, m.Close())
	}
	if m.lifetime.Err() != nil {
		return rpc.Unavailable
	}
	return nil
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
