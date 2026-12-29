package main

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	lf "vpnguard/adapters/linuxflow"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
)

func sameSource(a, b lf.FeedConfig) bool {
	return a.NetNS == b.NetNS && a.Stream == b.Stream && a.Scope == b.Scope && a.Ingress == b.Ingress && a.Interface == b.Interface && a.Zone == b.Zone && slices.Equal(a.Clients, b.Clients) && maps.Equal(a.Tunnels, b.Tunnels)
}

// The policy producer pins the collection identity but cannot supply a
// second version of any measured value in the watch-live protocol.
func (r *linuxReader) sensor(e *envelope) error {
	if r.feed == nil {
		if e.Collector != nil {
			return routing.ErrScope
		}
		return nil
	}
	c, l := e.Collector, e.Linux
	if c == nil || l == nil || l.Seen != 0 || l.Complete || l.Conntrack != "" || l.Generations != nil || l.Journal != nil || l.LatestHandshakes != "" || e.HealthSeen != 0 || e.Probes != nil ||
		c.NetNS != l.Origin.NetNS || c.Zone != l.Origin.Zone || c.Ingress != l.Origin.Ingress || c.Scope != l.Fence.Scope || len(c.Tunnels) != len(l.Origin.WireGuard) ||
		r.config != nil && !sameSource(*r.config, *c) {
		return routing.ErrScope
	}
	f, err := lf.ReadFeed(r.feed)
	if err != nil || !sameSource(f.Config, *c) || f.Sequence != l.Sequence || f.Journal.Stream != c.Stream || f.Journal.UntilMS > time.Now().UnixMilli() || len(f.Probes) != len(c.Tunnels) {
		return routing.ErrConflict
	}
	clients := map[netip.Addr]bool{}
	for _, b := range e.Snapshot.Bindings {
		if b.Member.Ingress == c.Ingress {
			clients[b.Source] = true
		}
	}
	if len(clients) != len(c.Clients) {
		return routing.ErrScope
	}
	for _, client := range c.Clients {
		if !clients[client] {
			return routing.ErrScope
		}
	}
	e.Probes = map[string]routebridge.TunnelProbe{}
	for exit, target := range c.Tunnels {
		probe, ok := f.Probes[exit]
		if !ok || target.Peer != l.Origin.WireGuard[exit] {
			return routing.ErrScope
		}
		e.Probes[exit] = routebridge.TunnelProbe{LinkUp: probe.LinkUp, RouteReady: probe.RouteReady, Reachable: probe.Reachable}
	}
	l.Complete = true
	l.Journal = &f.Journal
	l.Conntrack, l.LatestHandshakes = f.Conntrack, f.LatestHandshakes
	l.Seen = f.Journal.UntilMS / 1000
	e.HealthSeen = l.Seen
	r.config = c
	return nil
}
