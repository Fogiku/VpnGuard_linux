package modulehost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/store"
)

// The journal already scopes cursors by profile. Different installations of
// the same signed module need independent cursors even across separate groups.
// Keep the canonical installation path private and exclude process generation,
// signing keys and artifact version so an upgrade can resume the same stream.
func (s *installation) consumerID() string {
	namespace := s.config.Directory
	if s.identity != "" {
		// IDs contain no slashes, so these keys cannot overlap legacy paths.
		namespace = s.identity
	}
	return ModuleConsumer(namespace, s.id)
}

// ModuleConsumer derives the same durable mailbox for delivery and cleanup.
func ModuleConsumer(namespace, id string) string {
	digest := sha256.Sum256([]byte(namespace + "\x00" + id))
	return "slot_" + hex.EncodeToString(digest[:24])
}

// Called under g.mu. Publish a completed lifecycle transition atomically.
// A follower never takes g.mu or waits for another slot's IPC or backoff.
func (g *Group) publishSessions() {
	g.reportMu.Lock()
	defer g.reportMu.Unlock()
	for i := range g.slots {
		slot := &g.slots[i]
		if slot.live == slot.active {
			continue
		}
		if slot.replaced != nil {
			close(slot.replaced)
			slot.replaced = nil
		}
		slot.active = slot.live
		if slot.active != nil {
			slot.replaced = make(chan struct{})
		}
	}
}

// Follow attaches one synchronous pump to a started installation. The host
// runs one goroutine per subscribed slot and continues calling Check. Only
// Check spends restart attempts. A replacement child has an empty projection,
// so SQLite will supply either replay or a snapshot at the durable cursor.
// Stop/Close terminate the pump with Unavailable. Access and journal errors
// are returned to the caller, never treated as reasons to restart a child.
func (g *Group) Follow(ctx context.Context, id string, source LiveSource, limits store.ReplayLimits) error {
	if source == nil || !rpc.ValidID(id) {
		return rpc.Validation
	}
	var slot *installation
	for i := range g.slots {
		if g.slots[i].id == id {
			slot = &g.slots[i]
			break
		}
	}
	if slot == nil {
		return rpc.Validation
	}
	g.reportMu.Lock()
	if slot.active == nil {
		g.reportMu.Unlock()
		return rpc.Unavailable
	}
	if slot.following {
		g.reportMu.Unlock()
		return rpc.Conflict
	}
	slot.following = true
	g.reportMu.Unlock()
	defer func() {
		g.reportMu.Lock()
		slot.following = false
		g.reportMu.Unlock()
	}()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		g.reportMu.Lock()
		s, replaced := slot.active, slot.replaced
		g.reportMu.Unlock()
		if s == nil {
			return rpc.Unavailable
		}
		changed, err := source.WatchPolicy()
		if err != nil {
			return err
		}
		result, err := s.deliver(ctx, source, limits)
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), err)
		}
		if err != nil && err != rpc.Timeout && err != rpc.Unavailable {
			return err
		}
		if err == nil && result.Delivered {
			continue
		}
		// Never issue a second call on a failed transport. A normal idle
		// subscriber also wakes on new policy or signing-key revocation.
		if err != nil {
			changed = nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-replaced:
		case <-s.handle.lifetime.Done():
			if s.handle.revoked() {
				return manifest.ErrUntrusted
			}
			// Close happens before the new session becomes visible.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-replaced:
			}
		}
	}
}

// Serialize exactly one bounded delivery against Check and Stop. Never hold
// the service lock while waiting for policy changes. Managed.begin otherwise
// reports concurrent lifecycle calls as a conflict and Check reaps the child.
func (s *Service) deliver(ctx context.Context, source PolicySource, limits store.ReplayLimits) (DeliveryResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle.revoked() {
		return DeliveryResult{}, manifest.ErrUntrusted
	}
	if err := s.authorized(); err != nil {
		return DeliveryResult{}, err
	}
	if s.streamFailure != "" {
		return DeliveryResult{}, s.streamFailure
	}
	call, cancel := context.WithTimeout(ctx, s.config.Policy.CallTimeout)
	defer cancel()
	result, err := s.handle.DeliverNext(call, source, limits)
	var code rpc.Code
	if errors.As(err, &code) && (code == rpc.Timeout || code == rpc.Unavailable) && transient(err) {
		s.streamFailure = code
		return DeliveryResult{}, code
	}
	return result, err
}
