package main

import (
	"slices"
	"testing"
)

func TestColdWireGuardStandbyRequiresPolicyAndReadiness(t *testing.T) {
	sim := setup(t)
	old := Mods
	t.Cleanup(func() { Mods = old })
	gatewayConfig.values["vpn.extraWireGuard"], gatewayConfig.values[coldWireGuardKey] = "cold1,cold2", "cold1,cold2"
	p := &flowTestExit{id: "meduza", iface: "mdz0", mark: 0x11, table: 101}
	cold := &tunnelExit{iface: "cold1"}
	second := &tunnelExit{iface: "cold2"}
	Mods = []Module{p, cold, second}
	if err := sim.WriteFile("/etc/wireguard/cold1.conf", "[Interface]\nTable = off\n", 0600); err != nil {
		t.Fatal(err)
	}
	for _, m := range []*tunnelExit{cold, second} {
		m.Tick()
		if got := m.Standby(); got.State != "cold" || !got.CanWake || m.Ready() {
			t.Fatalf("unexpected cold state: %+v", got)
		}
	}
	model := defaultRoutes()
	model.Policy["meduza"] = ExitPolicy{Reserves: []string{cold.ID(), second.ID()}}
	providers := map[string]EgressProvider{p.ID(): moduleProvider(p), cold.ID(): cold, second.ID(): second}
	p.setSt(0, true, "ready", "")
	if got := standbyCandidates(model, providers); len(got) != 0 {
		t.Fatal("healthy primary requested a cold standby")
	}
	p.setSt(2, false, "unavailable", "")
	model.Policy[second.ID()] = ExitPolicy{Disabled: true}
	if got := standbyCandidates(model, providers); !slices.Equal(got, []EgressStandbyProvider{cold}) {
		t.Fatalf("unexpected wake candidates: %v", got)
	}
	if err := cold.Wake(); err != nil {
		t.Fatal(err)
	}
	if got := cold.Standby(); got.State != "warm" || got.CanWake || cold.Ready() {
		t.Fatalf("queueing a start bypassed the probe: %+v", got)
	}
	cold.Tick()
	if got := cold.Standby(); got.State != "hot" || !cold.Ready() {
		t.Fatalf("successful probe did not make standby ready: %+v", got)
	}
	if got := standbyCandidates(model, providers); len(got) != 0 {
		t.Fatal("ready standby started another service")
	}
}

func TestColdWireGuardRejectsGlobalSettings(t *testing.T) {
	for _, body := range []string{
		"",
		"Table = auto\n",
		"Table = off\nDNS = 192.0.2.1\n",
		"Table = off\nFwMark = 20\n",
		"Table = off\nSaveConfig = true\n",
		"Table = off\nPostUp = true\n",
	} {
		if verifyColdWireGuard("[Interface]\n"+body) == nil {
			t.Fatalf("accepted unsafe outbound configuration: %q", body)
		}
	}
	if _, err := parseColdWireGuard("not-listed", "listed"); err == nil {
		t.Fatal("accepted a service outside the configured WireGuard list")
	}
}
