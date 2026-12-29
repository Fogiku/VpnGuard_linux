package routebridge

import (
	"maps"
	"slices"

	"vpnguard/internal/core/routing"
)

// TunnelProbe is a trusted host observation at ShadowFrame.HealthSeen. A
// successful control-plane handshake alone does not establish reachability.
type TunnelProbe struct {
	LinkUp, RouteReady, Reachable bool
	Handshake                     *int64 `json:",omitempty"`
}

// Restrict, never promote, exits. The tunnel inventory is fixed at startup.
// Omitted probe data for a declared tunnel is negative evidence.
func restrictTunnels(exits []string, probes map[string]TunnelProbe, up map[string]bool, seen int64, requireHandshake bool) (map[string]string, error) {
	if len(exits) > 1024 || len(probes) > len(exits) {
		return nil, routing.ErrInvalid
	}
	states := make(map[string]string, len(exits))
	for _, exit := range exits {
		if !(routing.Target{Action: routing.Route, Exit: exit}).ValidObservation() || states[exit] != "" {
			return nil, routing.ErrInvalid
		}
		p, ok := probes[exit]
		switch {
		case !ok:
			states[exit] = "missing"
		case !p.LinkUp:
			states[exit] = "link_down"
		case !p.RouteReady:
			states[exit] = "route_missing"
		case p.Handshake != nil && (*p.Handshake < 0 || *p.Handshake > seen):
			return nil, routing.ErrStale
		case p.Handshake == nil && requireHandshake, p.Handshake != nil && *p.Handshake == 0:
			states[exit] = "no_handshake"
		case p.Handshake != nil && seen-*p.Handshake > 180-healthTTL:
			// A handshake must cover the entire 10-second health lease.
			states[exit] = "stale_handshake"
		case !p.Reachable:
			states[exit] = "unreachable"
		case !up[exit]:
			states[exit] = "disabled"
		default:
			states[exit] = "ready"
			continue
		}
		delete(up, exit)
	}
	for name := range probes {
		if states[name] == "" {
			return nil, routing.ErrScope
		}
	}
	return states, nil
}

const recoveryTicks = 2

// TunnelMonitor belongs to one serial stream and one fixed tunnel inventory.
// Its zero value accepts the first healthy observation. Keep the same monitor
// across executor restarts. On error discard the projection and stop the stream.
type TunnelMonitor struct {
	sequence  uint64
	seen, now int64
	exits     map[string]tunnelProgress
}

type tunnelProgress struct {
	ready                 bool
	confirming, handshake int64
}

// TunnelHealth is a complete replacement valid only until Until (exclusive).
type TunnelHealth struct {
	Up     map[string]bool
	States map[string]string
	Until  int64
}

// Observe intersects the host's enabled WireGuard inventory with measurements.
// Loss is immediate. A recovered tunnel needs two fresh positive observations
// at least two timestamp ticks apart. Re-reading one sample never qualifies.
func (m *TunnelMonitor) Observe(sequence uint64, enabled map[string]bool, probes map[string]TunnelProbe, seen, now int64) (TunnelHealth, error) {
	if len(enabled) == 0 || len(enabled) > 1024 {
		return TunnelHealth{}, routing.ErrInvalid
	}
	return m.review(sequence, slices.Collect(maps.Keys(enabled)), maps.Clone(enabled), probes, seen, now, true)
}

// review takes ownership of up. Shadow also supports non-WireGuard probes.
func (m *TunnelMonitor) review(sequence uint64, exits []string, up map[string]bool, probes map[string]TunnelProbe, seen, now int64, requireHandshake bool) (TunnelHealth, error) {
	if sequence <= m.sequence || seen <= 0 || seen < m.seen || now < m.now || seen > now || now-seen >= healthTTL || seen > 1<<40 {
		return TunnelHealth{}, routing.ErrStale
	}
	if m.sequence != 0 && len(exits) != len(m.exits) {
		return TunnelHealth{}, routing.ErrScope
	}
	states, err := restrictTunnels(exits, probes, up, seen, requireHandshake)
	if err != nil {
		return TunnelHealth{}, err
	}
	// A gap can hide negative samples. Never resume on a single positive
	// observation after expiry or an interruption of the sensor stream.
	continuous := sequence == m.sequence+1 && now < m.seen+healthTTL
	next := make(map[string]tunnelProgress, len(states))
	for name, state := range states {
		prev, known := m.exits[name]
		if m.sequence != 0 && !known {
			return TunnelHealth{}, routing.ErrScope
		}
		progress := tunnelProgress{handshake: prev.handshake}
		if ts := probes[name].Handshake; ts != nil && *ts != 0 {
			if *ts < prev.handshake || *ts > seen {
				return TunnelHealth{}, routing.ErrStale
			}
			progress.handshake = *ts
		}
		if state == "ready" {
			switch {
			case !known, continuous && prev.ready,
				continuous && prev.confirming != 0 && seen-prev.confirming >= recoveryTicks:
				progress.ready = true
			default:
				progress.confirming = seen
				if continuous && prev.confirming != 0 {
					progress.confirming = prev.confirming
				}
				states[name] = "recovering"
				delete(up, name)
			}
		}
		next[name] = progress
	}
	m.sequence, m.seen, m.now, m.exits = sequence, seen, now, next
	return TunnelHealth{Up: up, States: states, Until: seen + healthTTL}, nil
}

// CheckedTunnels validates one standalone snapshot. For a stream use Observe
// so an intermittent primary does not immediately displace a healthy reserve.
func CheckedTunnels(enabled map[string]bool, probes map[string]TunnelProbe, seen, now int64) (map[string]bool, int64, error) {
	var monitor TunnelMonitor
	health, err := monitor.Observe(1, enabled, probes, seen, now)
	return health.Up, health.Until, err
}
