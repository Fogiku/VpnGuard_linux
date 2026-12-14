package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLANEnrollmentInheritsNetworkPolicies(t *testing.T) {
	setup(t)
	gatewayConfig.values["net.wan"] = "eth0"
	rt.Profiles = append(rt.Profiles, Profile{ID: "lan", Name: "Локальный профиль", Rules: []Rule{{ID: "last", Last: true, Exit: "direct"}}})
	const requester = "192.168.1.25"
	netReq := ingressEnrollment{Type: "network", Interface: "eth0", Source: "192.168.1.0/24", Revision: routeRevision(rt)}
	if err := saveLANEnrollment(netReq, &lanObject{Profile: "lan", Access: "block", DNSAccess: "block"}, requester); err != nil {
		t.Fatal(err)
	}
	if err := confirmRouteChangeFrom(pendingRouteView().ID, requester); err != nil {
		t.Fatal(err)
	}
	device := ingressEnrollment{Type: "device", Interface: "eth0", Source: "192.168.1.99", Revision: routeRevision(rt)}
	if err := saveLANEnrollment(device, &lanObject{Access: "allow", MAC: "02:12:34:56:78:90"}, requester); err != nil {
		t.Fatal(err)
	}
	zones, err := configuredIngress()
	if err != nil || len(zones) != 1 || !slices.Equal(zones[0].Sources, []string{"192.168.1.0/24"}) {
		t.Fatalf("host trust duplicated the CIDR: %v %v", zones, err)
	}
	if rt.Clients[device.Source] != "" || lanProfile(rt, zones, device.Source) != "lan" {
		t.Fatal("device must inherit the network profile")
	}
	chain := lanObjectChain(rt, zones, netip.MustParseAddr(device.Source), "eth0")
	if len(chain) != 2 || chain[0].Access != "allow" || chain[1].Access != "block" {
		t.Fatalf("unexpected precedence: %+v", chain)
	}
	if _, _, access, _ := chooseLANDNS(chain, secureResolver{}, false); access != "block" {
		t.Fatal("the separate DNS policy did not inherit")
	}
	if ids := lanObjectChain(rt, zones, netip.MustParseAddr(device.Source), "lan1"); len(ids) != 0 {
		t.Fatal("policy matched a different ingress interface")
	}
	script := compileRoutes(routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}).nft
	allow := strings.Index(script, "ip saddr 192.168.1.99/32 return")
	block := strings.Index(script, "ip saddr 192.168.1.0/24 counter drop comment \"LAN access denied\"")
	if allow < 0 || block <= allow || !strings.Contains(script, "ether saddr != 02:12:34:56:78:90") {
		t.Fatalf("compiled admission order or MAC binding is missing: %d %d", allow, block)
	}
}

func TestLANReturnRouteAndPassiveObservation(t *testing.T) {
	setup(t)
	topology := lanTopology{
		interfaces: map[string]gatewayInterface{"lan0": {Name: "lan0", Up: true, Addresses: []string{"192.168.1.66/24"}}},
		routes:     []lanKernelRoute{{Destination: "default", Gateway: "192.168.1.1", Interface: "lan0"}},
	}
	network := netip.MustParsePrefix("192.168.100.0/24")
	if _, ok := topology.path("lan0", network); ok {
		t.Fatal("a default route must not authorize a remote network")
	}
	topology.routes = append(topology.routes, lanKernelRoute{Destination: network.String(), Gateway: "192.168.1.1", Interface: "lan0"})
	if via, ok := topology.path("lan0", network); !ok || via != "192.168.1.1" {
		t.Fatalf("valid remote network route rejected: %q %t", via, ok)
	}
	topology.routes = append(topology.routes, lanKernelRoute{Destination: "192.168.100.5", Gateway: "192.168.42.1", Interface: "lan0"})
	if _, ok := topology.path("lan0", network); ok {
		t.Fatal("conflicting more-specific route was overlooked")
	}
	raw := `{"nftables":[{"set":{"family":"inet","table":"vpnguard","name":"lan_seen_sources","elem":[
		{"elem":{"val":{"concat":["lan0","192.168.100.19","02:11:22:33:44:55"]},"counter":{"packets":1,"bytes":42}}}
	]}}]}`
	rows := readLANObservations(raw)
	now := time.Now()
	storeLANObservations(rows, 1, now)
	storeLANObservations(rows, 1, now.Add(5*time.Second))
	obs := lanObservationsAt(now.Unix())["lan0/192.168.100.19"]
	if obs.First != now.Unix() || obs.Last != now.Unix() {
		t.Fatalf("passive observations did not persist correctly: %+v", obs)
	}
	ctx := lanDeviceViewContext{model: rt, topology: topology, now: now}
	view := ctx.device(obs, obs.IP, obs.Interface, lanObject{}, false)
	if view.MAC != "" || view.Access != "" || view.Registered || view.Type != "remote" {
		t.Fatalf("remote observation was trusted or took its router's MAC: %+v", view)
	}
	if got := ctx.device(lanObservation{LinkMAC: "02:11:22:33:44:55"}, "192.168.1.15", "lan0", lanObject{}, false); got.MAC == "" || got.Access != "" || got.Type != "local" {
		t.Fatalf("on-link discovery was not separated from admission: %+v", got)
	}
}
