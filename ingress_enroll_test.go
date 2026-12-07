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
		{"device", "eth0", "192.168.201.5"},
		{"device", "lan0", "8.8.8.8"},
		{"device", "lan0", "192.168.201.5/32"},
		{"network", "lan0", "0.0.0.0/0"},
	} {
		if err := registerLocalIngress(req, ""); err == nil {
			t.Fatalf("invalid request accepted: %+v", req)
		}
	}
	cfgMap[ingressConfigKey] = `[{"interface":"lan0","role":"transit","sources":["192.168.201.0/24"]}]`
	if err := registerLocalIngress(ingressEnrollment{"device", "lan1", "192.168.201.5"}, ""); err == nil ||
		!strings.Contains(err.Error(), "пересекается") {
		t.Fatalf("source may only be trusted on one interface: %v", err)
	}
}
