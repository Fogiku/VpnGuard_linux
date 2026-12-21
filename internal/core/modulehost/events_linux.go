package modulehost

import (
	"context"
	"errors"
	"slices"

	"vpnguard/contracts/events"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/store"
)

// PolicySource is implemented by the trusted profile owner and by Store.
// Its raw snapshots must never be serialized onto the module channel.
type PolicySource interface {
	DeliverNext(context.Context, store.Subscription, events.Position, func(context.Context, store.Delivery) (events.Position, error)) (bool, error)
}

type DeliveryResult struct {
	Position           events.Position
	Reason             store.ResyncReason
	Delivered, Applied bool
}

// DeliverNext advances the host cursor only after a validated IPC receipt
// AND a successful SQLite acknowledgement. A fresh process has no projection
// and starts at zero. A durable cursor ahead of it causes snapshot recovery.
func (i *Instance) DeliverNext(ctx context.Context, source PolicySource, limits store.ReplayLimits) (DeliveryResult, error) {
	if source == nil {
		return DeliveryResult{}, rpc.Validation
	}
	if !i.delivery.TryLock() {
		return DeliveryResult{}, rpc.Conflict
	}
	defer i.delivery.Unlock()
	if i.stopped.Load() || i.Status().Health != lifecycle.Ready {
		return DeliveryResult{}, rpc.Unavailable
	}
	spec := i.installed.Verified().Manifest()
	if !slices.Contains(spec.Permissions, manifest.PolicyObserve) {
		return DeliveryResult{}, rpc.Denied
	}
	if limits.MaxBytes > 0 && uint64(limits.MaxBytes) > spec.Limits.QueueBytes {
		limits.MaxBytes = int(spec.Limits.QueueBytes)
	}
	profile := i.position.ProfileID
	consumer := "module_" + i.id
	q := store.Subscription{Consumer: consumer, Profile: profile, Limits: limits,
		Allowed: func(ctx context.Context, sub, scope string, snapshot bool) bool {
			if sub != consumer || scope != profile || ctx.Err() != nil || i.stopped.Load() || i.Status().Health != lifecycle.Ready {
				return false
			}
			return i.allow(rpc.PolicyEvent, scope, i.id) && (!snapshot || i.allow(rpc.PolicySnapshot, scope, i.id))
		}}
	var receipt rpc.Ack
	var reason store.ResyncReason
	delivered, err := source.DeliverNext(ctx, q, i.position, func(ctx context.Context, d store.Delivery) (events.Position, error) {
		if !q.Allowed(ctx, consumer, profile, d.Snapshot != nil) {
			return events.Position{}, rpc.Denied
		}
		frame := rpc.Delivery{Event: d.Event}
		if snap := d.Snapshot; snap != nil {
			frame.Snapshot = &rpc.Snapshot{Position: d.Position(), Generation: snap.Generation, TargetDigest: snap.TargetDigest}
		}
		ack, err := i.process.Deliver(ctx, frame)
		if err != nil {
			return events.Position{}, err
		}
		if ack.Position != d.Position() {
			return events.Position{}, rpc.Conflict
		}
		receipt, reason = ack, d.Reason
		return ack.Position, nil
	})
	if err != nil {
		return DeliveryResult{}, err
	}
	if delivered {
		i.position = receipt.Position
	}
	return DeliveryResult{Position: i.position, Reason: reason, Delivered: delivered, Applied: receipt.Applied}, nil
}

func (m *Managed) DeliverNext(ctx context.Context, source PolicySource, limits store.ReplayLimits) (DeliveryResult, error) {
	ctx, release, err := m.begin(ctx)
	if err != nil {
		return DeliveryResult{}, err
	}
	defer release()
	result, err := m.instance.DeliverNext(ctx, source, limits)
	if m.revoked() {
		return DeliveryResult{}, manifest.ErrUntrusted
	}
	if errors.Is(err, rpc.Timeout) || errors.Is(err, rpc.Unavailable) {
		m.failed.Store(true)
	}
	return result, err
}

type LiveSource interface {
	PolicySource
	WatchPolicy() (<-chan struct{}, error)
}

// Follow drains pending work and sleeps only while the journal is empty.
// The host owns the context and cancels it before Stop. An error goes back
// to the supervisor rather than spinning on denial or a broken transport.
func (m *Managed) Follow(ctx context.Context, source LiveSource, limits store.ReplayLimits) error {
	if source == nil {
		return rpc.Validation
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.lifetime.Err() != nil {
			return rpc.Unavailable
		}
		changed, err := source.WatchPolicy()
		if err != nil {
			return err
		}
		r, err := m.DeliverNext(ctx, source, limits)
		if err != nil {
			// SQLite can report its own interrupt while a subscription
			// is cancelled. Preserve both the cause and driver diagnostics.
			if cause := ctx.Err(); cause != nil && !errors.Is(err, cause) {
				return errors.Join(cause, err)
			}
			return err
		}
		if !r.Delivered {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-changed:
			case <-m.lifetime.Done():
				return rpc.Unavailable
			}
		}
	}
}
