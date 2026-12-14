package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLANModuleCycleKeepsWGSettings(t *testing.T) {
	setup(t)
	gatewayConfig.values["dns.serveWG"] = "true"
	gatewayConfig.values["dns.zapretPublic"] = "true"
	gatewayConfig.values["net.wan"] = "eth0"
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"lan","sources":["192.168.30.0/24"]}]`
	before, err := os.ReadFile(filepath.Join(DataDir, "wg.json"))
	if err != nil {
		t.Fatal(err)
	}
	peers := wgMod.Clients()
	if !wgEnabled() || len(peers) == 0 {
		t.Fatal("missing legacy clients")
	}
	if err := setModuleLifecycle("wg", false); err != nil {
		t.Fatal(err)
	}
	wgMod.Tick()
	if active(wgMod.unit()) || wgEnabled() || len(wgMod.Clients()) != 0 || len(wgMod.peerAddresses()) != 0 {
		t.Fatal("disabled server still active")
	}
	if _, err := wgMod.exportClient(peers[0].IP); err == nil {
		t.Fatal("disabled server exported client")
	}
	if _, err := wgMod.Do("restart", nil); err == nil {
		t.Fatal("disabled server restarted")
	}
	settings, err := readDNSClientSettings(nil)
	if err != nil || settings.WG || settings.WGAddress != "" {
		t.Fatalf("disabled DNS listener: %v", err)
	}
	if !slices.ContainsFunc(lifecycleOverview(), func(row lifecycleView) bool { return row.ID == "wg" && !row.Enabled && row.Available }) {
		t.Fatal("WG cannot be enabled from Modules")
	}
	if !familyEnabled("wg-client") {
		t.Fatal("server switch disabled outgoing WireGuard")
	}
	if err := loadCfg(); err != nil || wgEnabled() {
		t.Fatalf("WG state after reload: %v", err)
	}
	wgMod.d = wgData{}
	if err := setModuleLifecycle("wg", true); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(DataDir, "wg.json"))
	if err != nil || !bytes.Equal(before, after) || !active(wgMod.unit()) || len(wgMod.Clients()) != len(peers) {
		t.Fatalf("restore failed: %v", err)
	}
	if settings, err := readDNSClientSettings(nil); err != nil || !settings.WG {
		t.Fatalf("DNS setting lost: %v", err)
	}
}

func TestLANOnlyRoutesAndPanel(t *testing.T) {
	setup(t)
	for _, key := range []string{"modules.wg", "modules.telemost", "awg.enabled", "meduza.enabled", "modules.olc"} {
		gatewayConfig.values[key] = "false"
	}
	for _, family := range adapterFamilies {
		gatewayConfig.values["modules."+family.page] = "false"
	}
	gatewayConfig.values["net.defaultLANProfile"], gatewayConfig.values["net.wan"] = "true", "eth0"
	gatewayConfig.values["dns.serveWG"], gatewayConfig.values["dns.zapretPublic"] = "true", "true"
	rt = defaultRoutes()
	for _, raw := range []string{"", `[{"interface":"lan0","role":"lan","sources":["192.168.30.0/24"]}]`,
		`[{"interface":"eth0","role":"lan","shared":true,"sources":["192.168.30.0/24"]}]`} {
		gatewayConfig.values[ingressConfigKey] = raw
		rules, _ := Compile()
		if !strings.Contains(rules, "chain forward") || strings.Contains(rules, wgMod.iface()) || strings.Contains(rules, "wg_public_dns") || strings.Contains(rules, "{  }") || strings.Contains(rules, `ifname ""`) {
			t.Fatalf("invalid rules without WG: %s", rules)
		}
		if raw != "" && (!strings.Contains(rules, "goto client_policy") || !strings.Contains(rules, "masquerade")) {
			t.Fatal("LAN policy missing")
		}
	}
	state := buildPageState("settings", 0, "")
	healthResources := buildPageState("health", 0, "")["routeResources"].([]routeResource)
	if err := validateRouteResources(healthResources); err != nil {
		t.Fatalf("health must return the complete rollback registry: %v", err)
	}
	for _, m := range state["modules"].([]map[string]any) {
		if slices.Contains([]string{"wg", "meduza", "awg", "whitelist-bypass", "olcrtc-server"}, m["id"].(string)) {
			t.Fatalf("disabled module %s visible", m["id"])
		}
		for _, field := range m["fields"].([]Field) {
			if strings.HasPrefix(field.Key, "vpn.") || field.Key == "modules.olc" || field.Key == "dns.serveWG" {
				t.Fatalf("visible field %s", field.Key)
			}
		}
	}
	deps, err := readDependencyReport()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range deps.Components {
		if slices.Contains([]string{"wireguard-tools", "amneziawg-tools", "meduzavpn", "olcrtc", "whitelist-bypass", "openvpn"}, dep.ID) {
			t.Fatalf("inactive dependency %s", dep.ID)
		}
	}
	gatewayConfig.values["modules.wg"] = "true"
	if defaultRoutes().Profiles[0].Rules[1].Exit != "direct" {
		t.Fatal("switch changed default route")
	}
}

func TestLANOnlyDPISamplingAndConflict(t *testing.T) {
	setup(t)
	gatewayConfig.values["modules.wg"] = "false"
	source := wgMod.subnet() + ".10"
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"lan","sources":["` + source + `/32"]}]`
	if _, err := configuredIngress(); err != nil {
		t.Fatal(err)
	}
	m := &flowModule{at: time.Now(), rows: []flowRow{{Source: source}}}
	for range 3 {
		if lan := m.nextLAN(); len(lan) == 0 || lan[0] != source {
			t.Fatalf("missed LAN sample: %v", lan)
		}
	}
	if err := setModuleLifecycle("wg", true); err == nil || wgEnabled() {
		t.Fatal("WG overlaps LAN")
	}
}

func TestLANOnlyDNSAndFallback(t *testing.T) {
	setup(t)
	gatewayConfig.values["modules.wg"] = "false"
	gatewayConfig.values["zapret.enabled"] = "false"
	previous := routingDNS
	routingDNS = newDNSEngine(exchangeDNS)
	t.Cleanup(func() { routingDNS = previous })
	if tables := dnsMod.Tables(); len(tables) == 0 || strings.Contains(tables[0].Note, "WG") {
		t.Fatal("DNS view depends on disabled WG")
	}
	for _, action := range dnsMod.Actions() {
		if action.ID == "wg-profiles" {
			t.Fatal("WG export action visible")
		}
	}
	available := egressSnapshot{"direct": {up: true}}
	for _, want := range []string{"direct", "block"} {
		if got, _, _ := chooseExit("zapret", ExitPolicy{IfDown: want}, available.lookup); got != want {
			t.Fatalf("disabled primary fallback = %s, want %s", got, want)
		}
	}
}
