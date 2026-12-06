package main

import (
	"strings"
	"testing"
	"time"
)

type testEgress struct {
	id, iface string
	up        bool
}

func (p testEgress) ID() string   { return p.id }
func (p testEgress) Name() string { return p.id }
func (p testEgress) Ready() bool  { return p.up }
func (p testEgress) Exit() *Exit  { return &Exit{Iface: p.iface, AutoRoutes: true} }

func TestIndependentEgressProvider(t *testing.T) {
	setup(t)
	old := registeredEgress
	t.Cleanup(func() { registeredEgress = old })
	id := "external-gateway"
	p := testEgress{id, "gateway0", true}
	if err := RegisterEgressProvider(p); err != nil {
		t.Fatal(err)
	}
	for _, reserved := range []string{id, "direct", "zapret.raw", "bad/id"} {
		if RegisterEgressProvider(testEgress{reserved, "gateway0", true}) == nil {
			t.Fatalf("registered invalid or conflicting ID %q", reserved)
		}
	}
	reg, err := resolveRouteRegistry(true)
	if err != nil {
		t.Fatal(err)
	}
	if mod(id) != nil {
		t.Fatal("provider was registered as a UI module")
	}
	rt.Profiles[0].Rules = []Rule{{ID: "last", Exit: id, Last: true}}
	if err := validateRoutes(&rt); err != nil {
		t.Fatal(err)
	}
	if chosen, _, _ := resolveExit(id, rt.Policy); chosen != id {
		t.Fatalf("selected %q, want %q", chosen, id)
	}
	nft := compileRoutes(reg).nft
	if !strings.Contains(nft, `meta mark set 0x20`) || !strings.Contains(nft, `oifname != "gateway0" counter drop`) {
		t.Fatal("separately registered provider is missing from compiled rules")
	}
	out := buildPageState("routes", 0, "")
	for _, exit := range out["routes"].(map[string]any)["exits"].([]map[string]any) {
		if exit["id"] == id {
			if exit["assigned"] != true || exit["capabilities"].(egressCapabilities).Mode != "interface" {
				t.Fatalf("unexpected provider capabilities: %v", exit)
			}
			return
		}
	}
	t.Fatal("independent provider is missing from the capability registry")
}

func TestAdaptiveRecommendationFollowsPolicyAndFreshness(t *testing.T) {
	now := time.Unix(1000, 0)
	zero, loss, medium, low := 0.0, 10.0, 20.0, 5.0
	target := "192.0.2.1"
	available := egressSnapshot{"primary": {up: true}, "backup": {up: true}, "direct": {up: true}}
	ifaces := map[string]string{"primary": "wg0", "backup": "wg1", "direct": "eth0"}
	samples := []qualityResult{
		{ID: "primary", Iface: "wg0", Target: target, At: 990, Loss: &loss, RTT: &low, Received: 4},
		{ID: "backup", Iface: "wg1", Target: target, At: 992, Loss: &zero, RTT: &medium, Received: 5},
		{ID: "direct", Iface: "eth0", Target: target, At: 997, Loss: &zero, RTT: &low, Received: 5},
	}
	policy := ExitPolicy{Reserve: "backup", IfDown: "block"}
	got := recommendEgress("primary", policy, available, ifaces, samples, target, now)
	if got == nil || got.Exit != "backup" || got.SampledAt != 992 {
		t.Fatalf("unexpected recommendation: %+v", got)
	}
	policy.IfDown = "direct"
	if got := recommendEgress("primary", policy, available, ifaces, samples, target, now); got == nil || got.Exit != "backup" {
		t.Fatalf("the emergency action incorrectly displaced the reserve: %+v", got)
	}
	policy = ExitPolicy{Reserve: "direct", IfDown: "block"}
	if got := recommendEgress("primary", policy, available, ifaces, samples, target, now); got == nil || got.Exit != "direct" {
		t.Fatalf("direct is explicitly allowed as reserve but not recommended: %+v", got)
	}
	policy.Reserve = "backup"
	samples[1].Iface = "stale-wg"
	if recommendEgress("primary", policy, available, ifaces, samples, target, now) != nil {
		t.Fatal("used a sample from the wrong interface")
	}
	samples[1].Iface, samples[1].At = "wg1", 800
	if recommendEgress("primary", policy, available, ifaces, samples, target, now) != nil {
		t.Fatal("used an expired sample")
	}
}
