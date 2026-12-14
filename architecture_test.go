package main

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"
)

func TestCoverageIsolationExpiryAndReplacement(t *testing.T) {
	setup(t)
	now := time.Unix(100, 0)
	e := newDNSEngine(nil)
	e.now = func() time.Time { return now }
	e.tracked["cdn.test"] = now
	learn := func(host, ip string, ttl uint32) {
		q, _ := dnsRequest(host)
		m, err := dnsQuestion(dnsTestResponse(q, dnsTestA(host, ip, ttl)), true)
		if err != nil || !e.learn(m, e.generation, "test") {
			t.Fatal(host, err)
		}
	}
	learn("cdn.test", "192.0.2.1", 60)
	learn("a.cdn.test", "192.0.2.2", 2)
	ips, _ := e.lookupCoverage("cdn.test")
	ips[0] = "corrupted"
	check := func(expected ...string) {
		got, root := e.lookupCoverage("cdn.test")
		if !root || !slices.Equal(got, expected) {
			t.Fatalf("got %v root=%t expected %v", got, root, expected)
		}
	}
	check("192.0.2.1", "192.0.2.2")
	now = now.Add(2 * time.Second)
	check("192.0.2.1")
	learn("new.cdn.test", "192.0.2.3", 5)
	check("192.0.2.1", "192.0.2.3")
	e.mu.Lock()
	e.changeResolverLocked()
	e.mu.Unlock()
	if len(e.coverage) != 0 {
		t.Fatal("old resolver coverage retained")
	}
}
func TestPanelInventoryExpires(t *testing.T) {
	var p toolInventory
	now := time.Unix(100, 0)
	calls := 0
	probe := func(name string) bool { calls++; return name == "wg" }
	first := p.snapshot(now, probe)
	n := calls
	if !first["wg"] || p.snapshot(now.Add(time.Second), probe)["awg"] || calls != n {
		t.Fatal("incorrect snapshot")
	}
	if p.snapshot(now.Add(3*time.Second), func(string) bool { return false })["wg"] || !first["wg"] {
		t.Fatal("stale or mutated inventory")
	}
}
func TestPanelBindFailureDrains(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_HTTPS_LISTEN", "")
	t.Setenv("VPNGUARD_TLS_CERT", "")
	t.Setenv("VPNGUARD_TLS_KEY", "")
	old := listenAddr
	t.Cleanup(func() { listenAddr = old })
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	closeWeb, err := serveGateway(ctx, listener.Addr().String())
	if err == nil || ctx.Err() != nil {
		t.Fatalf("expected listener failure: %v", err)
	}
	if err := closeWeb(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestModuleRegistryPublication(t *testing.T) {
	mods, providers, frozen := Mods, registeredEgress, registryFrozen
	t.Cleanup(func() { Mods, registeredEgress, registryFrozen = mods, providers, frozen })
	Mods, registeredEgress, registryFrozen = nil, nil, false
	if err := RegisterEgressProvider(testEgress{id: "external"}); err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]string{{""}, {"tunnel", "tunnel"}, {"external"}} {
		Mods = nil
		for _, id := range ids {
			Register(&flowTestExit{id: id})
		}
		if err := freezeModules(); err == nil || registryFrozen {
			t.Fatal("published conflicting module IDs", ids)
		}
	}
	Mods = []Module{&flowTestExit{id: "tunnel"}}
	if err := freezeModules(); err != nil {
		t.Fatal(err)
	}
	if RegisterEgressProvider(testEgress{id: "new-exit"}) == nil {
		t.Fatal("accepted late provider")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("accepted late module")
		}
	}()
	Register(&flowTestExit{id: "another"})
}
