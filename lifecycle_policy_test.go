package main

import (
	"strings"
	"testing"
)

func TestDisabledManagedServicesCannotRestartFromModuleActions(t *testing.T) {
	setup(t)
	for _, target := range []struct{ id, key, unit string }{
		{"meduza", "meduza.enabled", "meduzavpnd"}, {"zapret", "zapret.enabled", zUnit},
	} {
		module := mod(target.id)
		if _, code := run("systemctl", "start", target.unit); code != 0 {
			t.Fatal(target.unit)
		}
		if err := module.Set(target.key, "false"); err != nil {
			t.Fatal(err)
		}
		if _, err := module.Do("restart", nil); err == nil {
			t.Fatalf("disabled module %s accepted restart", target.id)
		}
		module.Tick()
		if active(target.unit) || module.Status().Up || moduleDesiredReady(target.id) {
			t.Fatalf("disabled module %s stayed active", target.id)
		}
	}
}

func TestManagedIngressStartsOnlyDeclaredSafeService(t *testing.T) {
	sim := setup(t)
	gatewayConfig.values["net.wan"] = "eth0"
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"wg_customer","role":"wireguard-server","sources":["192.168.80.0/24"],"managed":true}]`
	zones, err := configuredIngress()
	if err != nil {
		t.Fatal(err)
	}
	profile := "[Interface]\nTable = off\nAddress = 192.168.80.1/24\n[Peer]\nAllowedIPs = 192.168.80.24/32\n"
	if _, err := parseIngress(strings.Replace(gatewayConfig.values[ingressConfigKey], "wireguard-server", "lan", 1), wgMod.iface(), wgMod.subnet()); err == nil {
		t.Fatal("management was enabled for a non-VPN ingress")
	}
	if err = zones[0].validateServiceProfile(strings.Replace(profile, "192.168.80.24/32", "0.0.0.0/0", 1)); err == nil {
		t.Fatal("peer could claim networks outside its ingress")
	}
	if err = zones[0].validateServiceProfile(strings.Replace(profile, "192.168.80.1/24", "192.168.80.1/0", 1)); err == nil {
		t.Fatal("server address would create an uncontrolled route")
	}
	if err = manageIngressService("wg_customer", "save-profile", "192.0.2.10", profile); err != nil {
		t.Fatal(err)
	}
	if saved, err := sim.ReadFile("/etc/wireguard/wg_customer.conf"); err != nil || saved != profile {
		t.Fatalf("profile was not written to the declared service: %v", err)
	}
	if err = manageIngressService("wg_customer", "start", "192.0.2.10", ""); err != nil {
		t.Fatal(err)
	}
	if !active("wg-quick@wg_customer.service") {
		t.Fatal("registered service did not start")
	}
	if err = manageIngressService("wg_customer", "save-profile", "192.0.2.10", profile); err == nil {
		t.Fatal("the running ingress profile was overwritten")
	}
	if err = manageIngressService("wg_customer", "stop", "192.168.80.24", ""); err == nil {
		t.Fatal("requester's own ingress was stopped")
	}
	if err = manageIngressService("wg_undeclared", "start", "192.0.2.10", ""); err == nil {
		t.Fatal("an undeclared service could be started")
	}
	if err = manageIngressService("wg_customer", "stop", "192.0.2.10", ""); err != nil || active("wg-quick@wg_customer.service") {
		t.Fatalf("registered service did not stop: %v", err)
	}
}

func TestLifecycleExclusionRequiresConfirmedReserve(t *testing.T) {
	model := defaultRoutes()
	controller := adaptiveController{available: egressSnapshot{
		"meduza": {name: "MeduzaVPN"}, "awg": {name: "AWG", up: true}, "zapret": {name: "zapret2", up: true},
	}}
	if err := validateLifecycleExclusion(model, "meduza", controller); err == nil {
		t.Fatal("module still admitted to routing")
	}
	rule := model.Policy["meduza"]
	rule.Disabled = true
	model.Policy["meduza"] = rule
	if err := validateLifecycleExclusion(model, "meduza", controller); err != nil {
		t.Fatal(err)
	}
	controller.available["awg"] = egressStatus{name: "AWG"}
	if err := validateLifecycleExclusion(model, "meduza", controller); err == nil {
		t.Fatal("module could be stopped while it is used and no fallback responds")
	}
}

func TestStrictCountryRejectsDirectFallbackAndUnverifiedDNS(t *testing.T) {
	setup(t)
	g := &GlobalEgressPolicy{Order: []string{"direct"}, Mode: "geo", IfDown: "direct", Country: "DE"}
	if err := validateGlobalEgress(g); err == nil {
		t.Fatal("strict mode allowed an explicit unverified fallback")
	}
	g.IfDown = "block"
	rt.Global = g
	if _, err := selectedDNSBinding("", "127.0.0.53:53"); err == nil {
		t.Fatal("local DNS allowed without an attested exit")
	}
}
