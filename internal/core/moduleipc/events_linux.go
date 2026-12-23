package moduleipc

import (
	"context"

	"vpnguard/contracts/rpc"
)

// Deliver shares the lifecycle's non-queuing slot and channel. The trusted
// host checks current operator grants before each call. The installation
// must also have requested the right in its signed manifest.
func (p *Process) Deliver(parent context.Context, d rpc.Delivery) (rpc.Ack, error) {
	if !p.observe {
		return rpc.Ack{}, rpc.Denied
	}
	if !p.mu.TryLock() {
		return rpc.Ack{}, rpc.Conflict
	}
	defer p.mu.Unlock()
	if p.closed || p.child == nil || p.session.Generation == 0 {
		return rpc.Ack{}, rpc.Unavailable
	}
	call, err := d.Bind(p.session)
	if err != nil {
		return rpc.Ack{}, err
	}
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()
	if err := interrupted(ctx); err != nil {
		return rpc.Ack{}, err
	}
	deadline, _ := ctx.Deadline()
	call.DeadlineUnixNano = deadline.UnixNano()
	if !p.stillIsolated() {
		p.discard()
		return rpc.Ack{}, rpc.Unavailable
	}
	reply, err := p.child.exchange(ctx, call, p.version)
	if err == nil && !p.stillIsolated() {
		p.discard()
		return rpc.Ack{}, rpc.Unavailable
	}
	if err != nil {
		p.discard()
		return rpc.Ack{}, err
	}
	if reply.Error != "" {
		return rpc.Ack{}, reply.Error
	}
	return reply.Ack, nil
}
