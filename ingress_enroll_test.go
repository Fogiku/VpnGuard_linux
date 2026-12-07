package main

import (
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
	cfgMap["net.wan"] = "eth0"
	for _, req := range []ingressEnrollment{
		{"device", "eth0", "192.168.201.5", false},
		{"device", "lan0", "8.8.8.8", false},
		{"device", "lan0", "192.168.201.5/32", false},
		{"network", "lan0", "0.0.0.0/0", false},
	} {
		if err := registerLocalIngress(req, ""); err == nil {
			t.Fatalf("invalid request accepted: %+v", req)
		}
	}
	cfgMap[ingressConfigKey] = `[{"interface":"lan0","role":"transit","sources":["192.168.201.0/24"]}]`
	if err := registerLocalIngress(ingressEnrollment{"device", "lan1", "192.168.201.5", false}, ""); err == nil ||
		!strings.Contains(err.Error(), "пересекается") {
		t.Fatalf("source may only be trusted on one interface: %v", err)
	}
}

func TestEnrollSharedWANDevice(t *testing.T) {
	setup(t)
	cfgMap["net.wan"] = "eth0"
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
	device := ingressEnrollment{Type: "device", Interface: "eth0", Source: "192.168.1.55", Shared: true}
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
