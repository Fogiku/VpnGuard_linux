package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLocalIngressEnrollmentAndRollback(t *testing.T) {
	setup(t)
	wanCache.Lock()
	wanCache.iface, wanCache.until = "", time.Time{}
	wanCache.Unlock()
	const requester = "192.168.1.5"
	device := ingressEnrollment{Type: "device", Interface: "lan0", Source: "192.168.201.50"}
	if err := registerLocalIngress(device, requester); err != nil {
		t.Fatal(err)
	}
	first := pendingRouteView()
	if first == nil || cfg("net.wan", "") != "eth0" || rt.Clients[device.Source] != rt.Profiles[0].ID {
		t.Fatalf("device was not assigned: pending=%v wan=%q clients=%v", first, cfg("net.wan", ""), rt.Clients)
	}
	if err := confirmRouteChangeFrom(first.ID, requester); err != nil {
		t.Fatal(err)
	}
	if err := registerLocalIngress(device, requester); err != nil || pendingRouteView() != nil {
		t.Fatal("duplicate device must be a no-op", err)
	}

	net := ingressEnrollment{Type: "network", Interface: "lan0", Source: "192.168.201.1/24"}
	if err := registerLocalIngress(net, requester); err != nil {
		t.Fatal(err)
	}
	zones, err := configuredIngress()
	if err != nil || len(zones) != 1 || !slices.Equal(zones[0].Sources, []string{"192.168.201.0/24"}) ||
		rt.Clients[device.Source] == "" {
		t.Fatalf("subnet should absorb its /32 and keep the client: %+v %v", zones, err)
	}
	pending := pendingRouteView()
	if pending == nil {
		t.Fatal("local subnet change must be confirmed")
	}
	recoverSimRouteTimeout(DataDir, pending.ID)
	zones, err = configuredIngress()
	if err != nil || len(zones) != 1 || !slices.Equal(zones[0].Sources, []string{"192.168.201.50/32"}) {
		t.Fatalf("timeout must restore prior LAN sources: %+v %v", zones, err)
	}
	if err := RollbackFrom(requester); err != nil {
		t.Fatal(err)
	}
	if _, found := rt.Clients[device.Source]; found || cfg(ingressConfigKey, "") != "" || cfg("net.wan", "") != "" {
		t.Fatal("rollback must restore the prior client list, ingress and WAN configuration")
	}
}

func TestLocalIngressRejectsWANAndWrongPort(t *testing.T) {
	setup(t)
	gatewayConfig.values["net.wan"] = "eth0"
	for _, req := range []ingressEnrollment{
		{Type: "device", Interface: "eth0", Source: "192.168.201.5"},
		{Type: "device", Interface: "lan0", Source: "8.8.8.8"},
		{Type: "device", Interface: "lan0", Source: "192.168.201.5/32"},
		{Type: "network", Interface: "lan0", Source: "0.0.0.0/0"},
	} {
		if err := registerLocalIngress(req, ""); err == nil {
			t.Fatalf("invalid request accepted: %+v", req)
		}
	}
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"transit","sources":["192.168.201.0/24"]}]`
	if err := registerLocalIngress(ingressEnrollment{Type: "device", Interface: "lan1", Source: "192.168.201.5"}, ""); err == nil ||
		!strings.Contains(err.Error(), "пересекается") {
		t.Fatalf("source may only be trusted on one interface: %v", err)
	}
}

func TestEnrollSharedWANDevice(t *testing.T) {
	setup(t)
	gatewayConfig.values["net.wan"] = "eth0"
	for _, req := range []ingressEnrollment{
		{Type: "device", Interface: "eth0", Source: "192.168.1.50", Shared: true},
		{Type: "device", Interface: "eth0", Source: "192.168.7.55", Shared: true},
		{Type: "device", Interface: "eth0", Source: "192.168.1.255", Shared: true},
		{Type: "network", Interface: "eth0", Source: "192.168.1.0/24", Shared: true},
	} {
		if err := registerLocalIngress(req, ""); err == nil {
			t.Fatalf("invalid shared registration: %+v", req)
		}
	}
	device := ingressEnrollment{Type: "device", Interface: "eth0", Source: "192.168.1.55"}
	if err := registerLocalIngress(device, ""); err != nil {
		t.Fatal(err)
	}
	zones, err := configuredIngress()
	if err != nil || len(zones) != 1 || !zones[0].Shared || !slices.Equal(zones[0].Sources, []string{"192.168.1.55/32"}) {
		t.Fatalf("shared ingress did not persist: %v %v", zones, err)
	}
	if err := validateIngressRoles(zones, egressProviders()); err != nil {
		t.Fatal(err)
	}
	if err := validateIngressInterfaces(zones, egressProviders(), "eth7"); err == nil {
		t.Fatal("shared ingress must remain anchored to WAN")
	}
	if got := rt.Clients[device.Source]; got != rt.Profiles[0].ID {
		t.Fatal("device did not receive a profile", got)
	}
	pending := pendingRouteView()
	if pending == nil {
		t.Fatal("missing confirmation journal")
	}
	recoverSimRouteTimeout(DataDir, pending.ID)
	if cfg(ingressConfigKey, "") != "" || rt.Clients[device.Source] != "" {
		t.Fatal("rollback failed to remove shared ingress")
	}
}

type routedDeviceTestSys struct {
	Sys
	reply string
}

func (s *routedDeviceTestSys) Run(timeout time.Duration, stdin, command string, args ...string) (string, int) {
	if command == "ip" && slices.Equal(args, []string{"-4", "-j", "route", "get", "fibmatch", "192.168.100.199"}) {
		return s.reply, 0
	}
	return s.Sys.Run(timeout, stdin, command, args...)
}

func TestEnrollRoutedSharedWANDevice(t *testing.T) {
	sim := setup(t)
	gatewayConfig.values["net.wan"] = "eth0"
	fixture := &routedDeviceTestSys{Sys: sim}
	S = fixture
	req := ingressEnrollment{Type: "device", Interface: "eth0", Source: "192.168.100.199"}
	for _, invalid := range []string{
		`[{"dst":"default","gateway":"192.168.1.1","dev":"eth0"}]`,
		`[{"dst":"192.168.100.0/24","gateway":"192.168.1.1","dev":"eth1"}]`,
		`[{"dst":"192.168.100.0/24","gateway":"192.168.1.1","dev":"eth0","table":"custom"}]`,
		`[{"dst":"192.168.100.0/24","gateway":"192.168.1.1","dev":"eth0","type":"unreachable"}]`,
		`[{"dst":"192.168.100.0/24","gateway":"192.168.2.1","dev":"eth0"}]`,
		`[{"dst":"192.168.100.0/24","dev":"eth0"}]`,
	} {
		fixture.reply = invalid
		err := registerLocalIngress(req, "")
		if err == nil || !strings.Contains(err.Error(), "обратный IPv4-маршрут к 192.168.100.199") || pendingRouteView() != nil {
			t.Fatalf("unexpected result for %s: %v", invalid, err)
		}
	}
	fixture.reply = `[{"dst":"192.168.100.0/24","gateway":"192.168.1.1","dev":"eth0"}]`
	if err := registerLocalIngress(req, ""); err != nil {
		t.Fatal(err)
	}
	zones, err := configuredIngress()
	if err != nil || len(zones) != 1 || !zones[0].Shared || !slices.Equal(zones[0].Sources, []string{"192.168.100.199/32"}) {
		t.Fatalf("registration widened trust beyond one IPv4: %v %v", zones, err)
	}
	if rt.Clients[req.Source] != rt.Profiles[0].ID {
		t.Fatal("routed device did not receive a profile")
	}

	row := gatewayInterface{Name: "eth0", Addresses: []string{"192.168.1.50/24"}}
	fixture.reply = `[{"dst":"192.168.100.199","gateway":"192.168.1.1","dev":"eth0","table":"main"}]`
	if !sharedPortRoutesDevice(row, netip.MustParseAddr(req.Source)) {
		t.Fatal("bare IPv4 destination in iproute2 host route rejected")
	}
}

func TestLANEditRejectsStaleAndDuplicate(t *testing.T) {
	setup(t)
	gatewayConfig.values["net.wan"] = "eth0"
	const ip = "192.168.201.50"
	req := ingressEnrollment{Type: "device", Interface: "lan0", Source: ip}
	for _, page := range []string{"clients", "add-ingress"} {
		routes := buildPageState(page, 0, "")["routes"].(map[string]any)
		if routes["revision"] != routeRevision(rt) || routes["configuration"] != nil {
			t.Errorf("%s must expose only the route revision", page)
		}
	}
	req.Revision = routeRevision(rt)
	rt.Clients[ip] = "p1"
	if err := saveLANEnrollment(req, &lanObject{Name: "stale"}, ""); err != errStaleRouteEdit || rt.Clients[ip] != "p1" || pendingRouteView() != nil {
		t.Fatalf("stale edit changed assignment: %v", err)
	}
	delete(rt.Clients, ip)
	rt.LAN = map[string]lanObject{ip: {Name: "original", Type: "device", Interface: "lan0", Access: "block", MAC: "02:11:22:33:44:55"}}
	req.Revision, req.CreateOnly = routeRevision(rt), true
	if err := saveLANEnrollment(req, &lanObject{Access: "allow"}, ""); err == nil || routeRevision(rt) != req.Revision || pendingRouteView() != nil {
		t.Fatalf("add dialog replaced policy: %v", err)
	}
}
