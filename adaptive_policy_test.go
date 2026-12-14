package main

import (
	"strings"
	"testing"
	"time"
)

func TestOrderedEgressReservesAndDisabledInstances(t *testing.T) {
	available := egressSnapshot{
		"primary": {name: "primary"},
		"first":   {name: "first"},
		"second":  {name: "second", up: true},
		"direct":  {name: "direct", up: true},
	}
	policy := ExitPolicy{Reserve: "direct", Reserves: []string{"first", "second"}, IfDown: "block"}
	if exit, _, _ := chooseExit("primary", policy, available.lookup); exit != "second" {
		t.Fatalf("want second reserve, got %s", exit)
	}
	if forecastExit("primary", policy, available)["bothDown"] != "block" {
		t.Fatal("an emergency direct exit escaped the block policy")
	}
	available["first"] = egressStatus{name: "first", up: true}
	if exit, _, _ := chooseExit("primary", policy, available.lookup); exit != "first" {
		t.Fatalf("want first reserve, got %s", exit)
	}

	setup(t)
	n := defaultRoutes()
	n.Policy["meduza"] = ExitPolicy{Reserves: []string{"awg", "awg"}}
	if err := validateRoutes(&n); err == nil {
		t.Fatal("accepted duplicate reserves")
	}
	n.Policy["meduza"] = ExitPolicy{Reserve: "awg", Disabled: true}
	n.Policy["awg"] = ExitPolicy{Disabled: true}
	if err := setRoutes(n); err != nil {
		t.Fatal(err)
	}
	if exit, _, _ := resolveExit("meduza", n.Policy); exit != "block" {
		t.Fatalf("disabled provider remained available: %s", exit)
	}
	if err := loadRoutes(); err != nil || !rt.Policy["meduza"].Disabled {
		t.Fatalf("instance disable state was lost on reload: %v", err)
	}
}

func TestAdaptiveCompilerUsesMetricsOnlyWithPinning(t *testing.T) {
	oldMods, oldDir, oldSim, oldSys, oldCfg := Mods, DataDir, Sim, S, gatewayConfig.values
	networkTelemetry.Lock()
	oldQuality, oldPrevious := networkTelemetry.Quality, networkTelemetry.Previous
	networkTelemetry.Unlock()
	t.Cleanup(func() {
		Mods, DataDir, Sim, S, gatewayConfig.values = oldMods, oldDir, oldSim, oldSys, oldCfg
		networkTelemetry.Lock()
		networkTelemetry.Quality, networkTelemetry.Previous = oldQuality, oldPrevious
		networkTelemetry.Unlock()
	})
	DataDir, Sim, S = t.TempDir(), true, newSim()
	gatewayConfig.values = map[string]string{"net.pinFlows": "true", "net.wan": "out0"}
	primary := &flowTestExit{id: "meduza", iface: "out1", mark: 0x11, table: 101}
	reserve := &flowTestExit{id: "awg", iface: "out2", mark: 0x12, table: 102}
	primary.setSt(0, true, "up", "")
	reserve.setSt(0, true, "up", "")
	Mods = []Module{primary, reserve}
	now := time.Now().Unix()
	zero, rttPrimary, rttReserve := 0.0, 100.0, 30.0
	networkTelemetry.Lock()
	networkTelemetry.Quality = []qualityResult{
		{ID: "meduza", Iface: "out1", Target: "1.1.1.1", At: now, Loss: &zero, RTT: &rttPrimary, Received: 5},
		{ID: "awg", Iface: "out2", Target: "1.1.1.1", At: now, Loss: &zero, RTT: &rttReserve, Received: 5},
	}
	networkTelemetry.Previous = nil
	networkTelemetry.Unlock()
	model := defaultRoutes()
	model.Profiles[0].Rules = []Rule{{ID: "last", Exit: "meduza", Last: true}}
	model.Policy["meduza"] = ExitPolicy{Reserves: []string{"awg"}, Adaptive: true}
	peers := []WgClient{{IP: "10.253.0.2"}}
	reg := routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}
	if script := compileRouteModel(reg, model, peers).nft; !strings.Contains(script, `meta mark set 0x11 ct mark set (ct mark & 0xff00ffff) | 0x110000 return comment "p1_last"`) {
		t.Fatal("one quality sample changed the selected exit")
	}
	networkTelemetry.Lock()
	for _, sample := range networkTelemetry.Quality {
		sample.At -= 30
		networkTelemetry.Previous = append(networkTelemetry.Previous, sample)
	}
	networkTelemetry.Unlock()
	script := compileRouteModel(reg, model, peers).nft
	if !strings.Contains(script, `meta mark set 0x12 ct mark set (ct mark & 0xff00ffff) | 0x120000 return comment "p1_last"`) ||
		!strings.Contains(script, `ct mark & 0x00ff0000 { `) {
		t.Fatal("new flows did not select the better reserve, or pinned-flow restoration is missing")
	}
	gatewayConfig.values["net.pinFlows"] = "false"
	script = compileRouteModel(reg, model, peers).nft
	if !strings.Contains(script, `meta mark set 0x11 return comment "p1_last"`) {
		t.Fatal("enabled adaptive policy without flow pinning")
	}
}
