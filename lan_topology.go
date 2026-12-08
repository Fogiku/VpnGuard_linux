package main

import (
	"encoding/json"
	"net/netip"
	"slices"
	"time"
)

type lanKernelRoute struct {
	Destination string   `json:"dst"`
	Gateway     string   `json:"gateway"`
	Interface   string   `json:"dev"`
	Type        string   `json:"type"`
	Flags       []string `json:"flags"`
}

type lanTopology struct {
	interfaces map[string]gatewayInterface
	routes     []lanKernelRoute
}

func currentLANTopology(zones []IngressZone) lanTopology {
	rows, _ := enrollmentInterfaces(zones)
	topology := lanTopology{interfaces: make(map[string]gatewayInterface, len(rows))}
	for _, row := range rows {
		topology.interfaces[row.Name] = row
	}
	out, _, code := runJSONCommand(2*time.Second, "", "ip", "-4", "-j", "route", "show", "table", "main")
	if code == 0 {
		_ = json.Unmarshal([]byte(out), &topology.routes)
	}
	return topology
}

func connectedLANPrefix(iface gatewayInterface, p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	if p.Bits() == 32 {
		return sharedPortContainsDevice(iface, p.Addr())
	}
	for _, raw := range iface.Addresses {
		n, err := netip.ParsePrefix(raw)
		if err == nil && n.Bits() <= p.Bits() && n.Contains(p.Addr()) && privateIngressPrefix(n) {
			return true
		}
	}
	return false
}

func (t lanTopology) path(iface string, p netip.Prefix) (string, bool) {
	row, ok := t.interfaces[iface]
	if !ok || !row.Up || !p.IsValid() || !privateIngressPrefix(p) {
		return "", false
	}
	if connectedLANPrefix(row, p) {
		return "", true
	}
	// The covering route and all overlapping, more specific routes must
	// return through the same directly reachable router. Ignore defaults.
	best := -1
	var selected lanKernelRoute
	for _, route := range t.routes {
		n := lanPrefix(route.Destination)
		if n.Bits() <= p.Bits() && n.Bits() > best && n.Contains(p.Addr()) {
			selected, best = route, n.Bits()
		}
	}
	gw, err := netip.ParseAddr(selected.Gateway)
	unicast := func(route lanKernelRoute) bool {
		return route.Interface == iface && route.Gateway == selected.Gateway &&
			(route.Type == "" || route.Type == "unicast") && !slices.Contains(route.Flags, "linkdown")
	}
	if best < 0 || !unicast(selected) || err != nil || p.Contains(gw) || !sharedPortContainsDevice(row, gw) {
		return "", false
	}
	for _, route := range t.routes {
		n := lanPrefix(route.Destination)
		if n.Bits() > best && n.Overlaps(p) && !unicast(route) {
			return "", false
		}
	}
	return selected.Gateway, true
}

func (t lanTopology) isTransit(iface, ip string) bool {
	for _, route := range t.routes {
		if route.Interface == iface && route.Gateway == ip {
			return true
		}
	}
	return false
}

func lanPathSignature(model Routes, topo lanTopology) string {
	keys := make([]string, 0, len(model.LAN))
	for id, object := range model.LAN {
		if object.Type == "router" {
			continue
		}
		if via, ok := topo.path(object.Interface, lanPrefix(id)); ok && via == object.Via {
			keys = append(keys, id)
		}
	}
	slices.Sort(keys)
	var data []byte
	for _, id := range keys {
		data = append(data, 0)
		data = append(data, id...)
	}
	return draftHash(string(data))
}
