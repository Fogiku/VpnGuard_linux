package routebridge

import "vpnguard/internal/core/routing"

// TunnelProbe is a trusted host observation at ShadowFrame.HealthSeen. A
// successful control-plane handshake alone does not establish reachability.
type TunnelProbe struct {
	LinkUp, RouteReady, Reachable bool
}

// Restrict, never promote, exits. The tunnel inventory is fixed at startup.
// Omitted probe data for a declared tunnel is negative evidence.
func restrictTunnels(exits []string, probes map[string]TunnelProbe, up map[string]bool) (map[string]string, error) {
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
