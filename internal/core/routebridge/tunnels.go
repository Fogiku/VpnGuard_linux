package routebridge

import "vpnguard/internal/core/routing"

// TunnelProbe is a trusted host observation at ShadowFrame.HealthSeen. A
// successful control-plane handshake alone does not establish reachability.
type TunnelProbe struct {
	LinkUp, RouteReady, Reachable bool
	Handshake                     *int64 `json:",omitempty"`
}

// Restrict, never promote, exits. The tunnel inventory is fixed at startup.
// Omitted probe data for a declared tunnel is negative evidence.
func restrictTunnels(exits []string, probes map[string]TunnelProbe, up map[string]bool, seen int64) (map[string]string, error) {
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
		case p.Handshake != nil && *p.Handshake == 0:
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

// CheckedTunnels intersects the host's enabled inventory with authenticated
// measurements. A missing handshake cannot authorize a WireGuard route. Bind
// the executor's deadline to the returned expiry, including after a restart.
func CheckedTunnels(enabled map[string]bool, probes map[string]TunnelProbe, seen, now int64) (map[string]bool, int64, error) {
	if seen <= 0 || seen > now || now-seen >= healthTTL || seen > 1<<40 {
		return nil, 0, routing.ErrStale
	}
	if len(enabled) == 0 || len(enabled) > 1024 {
		return nil, 0, routing.ErrInvalid
	}
	up := make(map[string]bool, len(enabled))
	names := make([]string, 0, len(enabled))
	for name, on := range enabled {
		names = append(names, name)
		if on && probes[name].Handshake != nil {
			up[name] = true
		}
	}
	if _, err := restrictTunnels(names, probes, up, seen); err != nil {
		return nil, 0, err
	}
	return up, seen + healthTTL, nil
}
