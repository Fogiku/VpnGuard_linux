package main

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestGlobalEgressKeepsConfiguredBoundary(t *testing.T) {
	setup(t)
	g := &GlobalEgressPolicy{Order: []string{"meduza", "awg"}, Mode: "priority", IfDown: "block"}
	c := adaptiveController{global: g, available: egressSnapshot{
		"direct": {name: "WAN", up: true},
		"awg":    {name: "AmneziaWG", up: true},
	}}
	if got, _, _ := c.choose(globalEgressID, ExitPolicy{}); got != "awg" {
		t.Fatalf("want configured reserve, got %q", got)
	}
	g.Mode = "manual"
	if got, _, _ := c.choose(globalEgressID, ExitPolicy{}); got != "block" {
		t.Fatalf("manual policy chose unexpected exit %q", got)
	}
	g.IfDown = "direct"
	if got, _, _ := c.choose(globalEgressID, ExitPolicy{}); got != "direct" {
		t.Fatalf("explicit Direct fallback not applied: %q", got)
	}
	g.Order = append(g.Order, "awg")
	if err := validateGlobalEgress(g); err == nil {
		t.Fatal("duplicate exit accepted")
	}
}

func TestRouteEditorRejectsStaleRevisionAndShadowedRules(t *testing.T) {
	setup(t)
	model := defaultRoutes()
	rev := routeRevision(model)
	model.Profiles[0].Rules[0].Title = "Переименование"
	if rev == routeRevision(model) {
		t.Fatal("metadata edit must change the revision")
	}
	if err := setRoutesRevision(model, "", "stale"); err == nil || !strings.Contains(err.Error(), "Маршруты изменились") {
		t.Fatalf("stale revision accepted: %v", err)
	}
	first := Rule{ID: "older", Match: "192.0.2.1, 198.51.100.5", Exit: "meduza"}
	copyRule := Rule{ID: "copy", Match: "198.51.100.5, 192.0.2.1", Exit: "awg"}
	model.Profiles[0].Rules = append([]Rule{first, copyRule}, model.Profiles[0].Rules...)
	if err := validateRouteEdits(model); err == nil {
		t.Fatal("shadowed active rule accepted")
	}
	model.Profiles[0].Rules[1].Disabled = true
	if err := validateRouteEdits(model); err != nil {
		t.Fatalf("disabled copy rejected: %v", err)
	}
	model.Profiles[0].Rules[1].ID = "older"
	if err := validateRouteEdits(model); err == nil {
		t.Fatal("duplicate rule identity accepted")
	}
}

func TestIngressRejectsAmbiguousAndUnboundedTrust(t *testing.T) {
	for _, raw := range []string{
		`[{"interface":"wan0","role":"lan","sources":["0.0.0.0/0"]}]`,
		`[{"interface":"land0","role":"lan","sources":["10.253.0.0/16"]}]`,
		`[{"interface":"land0","role":"lan","sources":["192.168.10.0/24","192.168.10.128/25"]}]`,
		`[{"interface":"wg_server","role":"lan","sources":["192.168.10.0/24"]}]`,
	} {
		if _, err := parseIngress(raw, "wg_server", "10.253.0"); err == nil {
			t.Fatalf("accepted unsafe ingress %s", raw)
		}
	}
}

func TestIngressAttachesIndependentProvisionedTunnels(t *testing.T) {
	zones, err := parseIngress(`[
	 {"interface":"wg_customer","role":"wireguard-server","sources":["192.168.80.0/24"]},
	 {"interface":"awg_customer","role":"amneziawg-server","sources":["192.168.81.0/24"]}
	]`, "wg_server", "10.253.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 2 || ingressZoneFor(zones, "192.168.81.25") != "awg_customer" || ingressZoneFor(zones, "192.168.80.25") != "wg_customer" {
		t.Fatalf("incoming tunnel definitions were not kept distinct: %+v", zones)
	}
}

func TestPolicyLANIngressIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	oldS, oldSim, oldData, oldCfg, oldMods := S, Sim, DataDir, gatewayConfig.values, Mods
	t.Cleanup(func() { S, Sim, DataDir, gatewayConfig.values, Mods = oldS, oldSim, oldData, oldCfg, oldMods })
	S, Sim, DataDir = realSys{}, false, t.TempDir()
	gatewayConfig.values = map[string]string{
		"net.wan": "uplink0", "net.pinFlows": "true",
		ingressConfigKey: `[{"interface":"lan0","role":"lan","sources":["192.168.111.0/24"]}]`,
	}
	direct := &flowTestExit{id: "direct", iface: "uplink0", mark: 0x14}
	block := &flowTestExit{id: "block", mark: 0x1f}
	direct.setSt(0, true, "ready", "")
	Mods = []Module{direct, block}
	client, wan, unknown := kernelNamespace(t), kernelNamespace(t), kernelNamespace(t)
	connect := func(name, ns, peer, local, remote string) {
		t.Helper()
		for _, command := range [][]string{
			{"ip", "link", "add", name, "type", "veth", "peer", "name", peer},
			{"ip", "link", "set", peer, "netns", ns},
			{"ip", "addr", "add", local, "dev", name},
			{"ip", "link", "set", name, "up"},
			{"nsenter", "-t", ns, "-n", "ip", "addr", "add", remote, "dev", peer},
			{"nsenter", "-t", ns, "-n", "ip", "link", "set", peer, "up"},
		} {
			kernelCommand(t, command...)
		}
	}
	connect("lan0", client, "peer0", "192.168.111.1/24", "192.168.111.2/24")
	connect("uplink0", wan, "peer0", "198.18.92.1/24", "198.18.92.2/24")
	connect("other0", unknown, "peer0", "192.168.112.1/24", "192.168.112.2/24")
	kernelCommand(t, "nsenter", "-t", client, "-n", "ip", "route", "add", "default", "via", "192.168.111.1")
	kernelCommand(t, "nsenter", "-t", unknown, "-n", "ip", "route", "add", "default", "via", "192.168.112.1")
	kernelCommand(t, "nsenter", "-t", client, "-n", "ip", "addr", "add", "192.168.199.2/32", "dev", "peer0")
	kernelCommand(t, "sysctl", "-w", "net.ipv4.ip_forward=1")
	load := func(script string) {
		t.Helper()
		if out, code := S.Run(5*time.Second, script, "nft", "-f", "-"); code != 0 {
			t.Fatalf("nft exit %d: %s\n%s", code, out, script)
		}
	}
	zones, err := configuredIngress()
	if err != nil {
		t.Fatal(err)
	}
	load(ingressGuardRules(zones, wgMod.iface()))
	ping := func(namespace, source string, shouldPass bool) {
		t.Helper()
		out, err := exec.Command("nsenter", "-t", namespace, "-n", "ping", "-4", "-c", "1", "-W", "1", "-I", source, "198.18.92.2").CombinedOutput()
		if (err == nil) != shouldPass {
			t.Fatalf("ping from %s success=%t: %v %s", source, shouldPass, err, out)
		}
		if err != nil {
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 1 {
				t.Fatalf("ping did not execute as a delivery probe: %v %s", err, out)
			}
		}
	}
	ping(client, "192.168.111.2", false)
	model := Routes{Profiles: []Profile{{ID: "p1", Rules: []Rule{{ID: "default", Exit: globalEgressID, Last: true}}}},
		Global: &GlobalEgressPolicy{Order: []string{"direct"}, Mode: "priority", IfDown: "block"}}
	reg := routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}
	load(compileRouteModel(reg, model, nil).nft)
	ping(client, "192.168.111.2", false)
	if err := markIngressGuardReady(); err != nil {
		t.Fatal(err)
	}
	ping(client, "192.168.111.2", true)
	wanCounter := func() string {
		t.Helper()
		out, code := run("nsenter", "-t", wan, "-n", "nft", "list", "chain", "inet", "canary", "observe")
		if code != 0 {
			t.Fatal(out)
		}
		return out
	}
	canary := `table inet canary {
  chain observe {
    type filter hook input priority filter; policy accept;
    ip protocol icmp counter
  }
}
`
	if out, code := S.Run(5*time.Second, canary, "nsenter", "-t", wan, "-n", "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	ping(client, "192.168.199.2", false)
	ping(unknown, "192.168.112.2", false)
	if counts := wanCounter(); !strings.Contains(counts, "counter packets 0 bytes 0") {
		t.Fatalf("an untrusted packet reached the WAN: %s", counts)
	}
	ping(client, "192.168.111.2", true)
	if counts := wanCounter(); !strings.Contains(counts, "counter packets 1 bytes ") {
		t.Fatalf("the canary did not see the trusted control packet: %s", counts)
	}
	output, code := run("nft", "-j", "list", "table", "inet", "vpnguard")
	if code != 0 {
		t.Fatal(output)
	}
	totals := make(map[string]packetTotals)
	clients := make(map[string]ingressClientTraffic)
	if _, _, err := parsePolicyCounters(output, nil, &zapretTraffic{}, totals, clients); err != nil {
		t.Fatal(err)
	}
	pc := clients["192.168.111.2"]
	if totals["upload.lan0"].Bytes == 0 || totals["download.lan0"].Bytes == 0 || pc.Upload == nil || pc.Download == nil ||
		pc.Upload.Bytes == 0 || pc.Download.Bytes == 0 || clients["192.168.199.2"].Upload != nil {
		t.Fatalf("LAN totals or per-client counters are missing: %v %v", totals, pc)
	}
	model.Global.Order = []string{"meduza"}
	load(compileRouteModel(reg, model, nil).nft)
	ping(client, "192.168.111.2", false)

	t.Setenv("VPNGUARD_GEO_ENDPOINT", "https://geo.example.test/country")
	t.Setenv("VPNGUARD_GEO_IPV4", "192.0.2.10")
	model.Global = &GlobalEgressPolicy{Order: []string{"direct"}, Mode: "geo", IfDown: "block", Country: "DE"}
	geoEvidence.Lock()
	oldProofs := geoEvidence.rows
	geoEvidence.rows = nil
	geoEvidence.Unlock()
	t.Cleanup(func() {
		geoEvidence.Lock()
		geoEvidence.rows = oldProofs
		geoEvidence.Unlock()
	})
	load(compileRouteModel(reg, model, nil).nft)
	ping(client, "192.168.111.2", false)
	link, err := net.InterfaceByName("uplink0")
	if err != nil {
		t.Fatal(err)
	}
	source, err := configuredGeoEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(5 * time.Second).Truncate(time.Second)
	geoEvidence.Lock()
	geoEvidence.rows = map[string]geoProof{"direct": {"DE", link.Name, link.Index, source, until}}
	geoEvidence.Unlock()
	load(compileRouteModel(reg, model, nil).nft)
	ping(client, "192.168.111.2", true)
	time.Sleep(time.Until(until) + 150*time.Millisecond)
	ping(client, "192.168.111.2", false)
}

func TestNetplanPreviewValidatesAddressAndVLAN(t *testing.T) {
	plan := InterfacePlan{Interface: "lan50", Parent: "enp2s0", VLAN: 50, Role: "lan",
		Mode: "static", Address: "192.168.50.10/24", Gateway: "192.168.50.1", IPv6: "off", MTU: 1500}
	preview, err := plan.preview()
	if err != nil || !strings.Contains(string(preview), `"id": 50`) || !strings.Contains(string(preview), plan.Gateway) {
		t.Fatalf("invalid VLAN preview: %v %s", err, preview)
	}
	plan.Gateway = "192.168.51.1"
	if _, err := plan.preview(); err == nil {
		t.Fatal("foreign gateway accepted")
	}
	plan.Mode = "dhcp"
	if _, err := plan.preview(); err == nil {
		t.Fatal("static configuration accepted for DHCP")
	}
}
