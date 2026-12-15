package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLANEnrollmentKeepsExplicitAssignment(t *testing.T) {
	setup(t)
	const ip = "192.168.201.50"
	gatewayConfig.values["net.wan"] = "eth0"
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"lan","sources":["192.168.201.0/24"]}]`
	zones, err := configuredIngress()
	if err != nil {
		t.Fatal(err)
	}
	rt.Profiles = append(rt.Profiles, Profile{ID: "p2", Name: "Network", Rules: []Rule{{ID: "all", Last: true, Exit: "block"}}})
	rt.LAN = map[string]lanObject{"192.168.201.0/24": {Interface: "lan0", Type: "network", Profile: "p2"}}
	rt.Clients[ip] = "p1"
	view := lanDeviceViewContext{model: rt, zones: zones, topology: currentLANTopology(zones), now: time.Now()}
	explicit := view.device(lanObservation{}, ip, "lan0", lanObject{}, false)
	inherited := view.device(lanObservation{}, "192.168.201.51", "lan0", lanObject{}, false)
	if explicit.Profile != "p1" || explicit.Policy.Profile != "p1" || explicit.ProfileSource != "device" ||
		inherited.Profile != "p2" || inherited.Policy.Profile != "" || inherited.ProfileSource != "network" {
		t.Fatalf("unexpected assignments: %+v %+v", explicit, inherited)
	}
	explicit.Policy.Name = "Desktop"
	if err := saveLANEnrollment(ingressEnrollment{Type: "device", Interface: "lan0", Source: ip, Revision: routeRevision(rt)}, &explicit.Policy, ""); err != nil {
		t.Fatal(err)
	}
	if rt.Clients[ip] != "" || rt.LAN[ip].Profile != "p1" || lanProfile(rt, zones, ip) != "p1" {
		t.Fatal("registering a device lost its explicit assignment")
	}
}

func TestLANWGPolicyOrder(t *testing.T) {
	setup(t)
	const lan, wg = "192.168.201.50", "10.253.0.2"
	zones := []IngressZone{{Interface: "lan0", Role: "lan", Sources: []string{"192.168.201.0/24"}}}
	model := serviceTestModel(routeService{Name: "Test", Addresses: []string{"198.18.92.2"}})
	model.Profiles = append(model.Profiles, Profile{ID: "p2", Rules: []Rule{{ID: "other", Last: true, Exit: "direct"}}})
	model.LAN = map[string]lanObject{"192.168.201.0/24": {Interface: "lan0", Type: "network", Profile: "p1"}}
	model.Clients[wg] = "p1"
	for _, ip := range []string{wg, lan} {
		model.Overrides[ip] = []Rule{{ID: "first", Match: "udp:53", Exit: "block"}, {ID: "personal", Last: true, Exit: "direct"}}
	}
	for _, private := range []bool{false, true} {
		snapshot := serviceSnapshot{}
		if private {
			snapshot.private = map[string]resolvedServices{lan: {}, wg: {}}
		}
		order := map[string][]string{}
		emitSourcePolicies(model, zones, []WgClient{{IP: wg}}, orderedLANPolicies(model, zones), snapshot, func(src string, r Rule, tag string) {
			for _, ip := range []string{wg, lan} {
				if src == "ip saddr "+ip || src == "ip saddr @c_p1" {
					order[ip] = append(order[ip], r.ID+"/"+r.Exit)
				}
			}
		}, func(s string) {
			if private || !strings.Contains(s, lan) || !strings.Contains(s, wg) {
				t.Fatalf("unexpected set: %s", s)
			}
		}, nil)
		for _, ip := range []string{wg, lan} {
			if got := strings.Join(order[ip], ","); got != "first/block,call/direct,personal/direct,all/block" {
				t.Errorf("private=%v %s: %s", private, ip, got)
			}
		}
	}
}

func TestLANPresenceAcrossPages(t *testing.T) {
	setup(t)
	const ip = "192.168.201.50"
	gatewayConfig.values["net.wan"] = "eth0"
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"lan","sources":["192.168.201.50/32"]}]`
	now := time.Now()
	zones, _ := configuredIngress()
	networkTelemetry.Lock()
	old := networkTelemetry.Counters
	networkTelemetry.Counters = ruleCountView{}
	networkTelemetry.Unlock()
	t.Cleanup(func() { networkTelemetry.Lock(); networkTelemetry.Counters = old; networkTelemetry.Unlock() })
	check := func(active bool, source string) {
		t.Helper()
		for _, page := range []string{"home", "clients", "routes"} {
			state := buildPageState(page, 0, "")
			found := 0
			for _, c := range state["routes"].(map[string]any)["clients"].([]map[string]any) {
				if c["ip"] == ip {
					found++
					if c["on"] != active || c["activity"] != source || c["ingress"] != "lan0" {
						t.Fatalf("%s: %+v", page, c)
					}
				}
			}
			if found != 1 {
				t.Fatalf("%s missing or duplicate device", page)
			}
			if page == "clients" {
				ok := false
				for _, r := range state["lanClients"].([]lanViewRow) {
					if r.ID == ip && r.Interface == "lan0" {
						ok = r.Active == active && r.Activity == source
					}
				}
				if !ok {
					t.Fatalf("inconsistent LAN row: %+v", state["lanClients"])
				}
			}
		}
	}
	check(false, "")
	const mac = "02:00:00:00:00:01"
	storeLANObservations([]lanObservation{{IP: ip, Interface: "lan1", LinkMAC: mac, packets: 1}}, 1, now)
	check(false, "")
	storeLANObservations([]lanObservation{{IP: ip, Interface: "lan0", LinkMAC: mac, packets: 1}}, 1, now.Add(-100*time.Second))
	check(false, "packet")
	peers := reachableLANNeighbours(`[{"dst":"192.168.201.50","dev":"lan0","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]},{"dst":"192.168.201.50","dev":"lan1","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]},{"dst":"192.168.201.51","dev":"lan0","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]}]`, zones, now.Unix())
	if len(peers) != 1 {
		t.Fatal(peers)
	}
	lanDiscovery.Lock()
	lanDiscovery.reachable = peers
	lanDiscovery.Unlock()
	check(true, "neighbor")
	lanDiscovery.Lock()
	lanDiscovery.reachable = nil
	lanDiscovery.Unlock()
	storeLANObservations([]lanObservation{{IP: ip, Interface: "lan0", LinkMAC: mac, packets: 2}}, 1, now.Add(-30*time.Second))
	check(true, "packet")
	remain := int64(899)
	view := ruleCountView{At: now.Unix(), Revision: routeCounterRevision.Load(), Clients: map[string]ingressClientTraffic{ip: {Download: &packetTotals{Bytes: 1400, Packets: 1}, remaining: &remain}}}
	updateClientTraffic(ruleCountView{}, view)
	if view.Clients[ip].DownloadBPS != nil || view.Clients[ip].Last != now.Unix()-1 {
		t.Fatal("first sample should not invent a rate")
	}
	networkTelemetry.Lock()
	networkTelemetry.Counters = view
	networkTelemetry.Unlock()
	check(true, "traffic")
	if recentLANActivity(now.Unix()-91, now.Unix()) || recentLANActivity(now.Unix()+3600, now.Unix()) {
		t.Fatal("stale or future sample")
	}
}

func TestLANCounterExpiry(t *testing.T) {
	const ip = "192.168.201.50"
	sample := func(previous ruleCountView, at int64, expires, bytes int) ruleCountView {
		raw := fmt.Sprintf(`{"nftables":[{"set":{"family":"inet","table":"vpnguard","name":"observed_lan_upload","elem":[{"elem":{"val":"192.168.201.50","expires":%d,"counter":{"packets":1,"bytes":%d}}}]}}]}`, expires, bytes)
		view := ruleCountView{At: at, Clients: map[string]ingressClientTraffic{}}
		if _, _, err := parsePolicyCounters(raw, nil, nil, nil, view.Clients); err != nil {
			t.Fatal(err)
		}
		updateClientTraffic(previous, view)
		return view
	}
	a := sample(ruleCountView{}, 1000, 641, 1450)
	b := sample(a, 1010, 631, 1450)
	c := sample(b, 1020, 899, 2420)
	d := sample(c, 1030, 889, 2420)
	if a.Clients[ip].Last != 741 || b.Clients[ip].Last != 741 || c.Clients[ip].Last != 1020 || d.Clients[ip].Last != 1020 || *d.Clients[ip].UploadBPS != 0 {
		t.Fatal(a, b, c, d)
	}
}

func TestLANHintOwnershipAndRuleCounters(t *testing.T) {
	setup(t)
	gatewayConfig.values["net.wan"] = "eth0"
	gatewayConfig.values["modules.wg"] = "false"
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"lan","sources":["192.168.201.0/24"]}]`
	zones, err := configuredIngress()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	const ip = "192.168.201.51"
	rt.LAN = map[string]lanObject{"192.168.201.0/24": {Interface: "lan0", Type: "network", Profile: "p1"}}
	for _, prefix := range []string{"p1", "lan/p1", "lan_192.168.201.0/24"} {
		raw := prefix + "_" + rt.Profiles[0].Rules[0].ID
		key := safeRuleTag(raw)
		title, set := dnsRuleSet(key)
		if title == "" || title != ruleLabels()[key] || set != routeAddressSet(raw) {
			t.Fatalf("incorrect diagnostic mapping for %s: %q, %q", raw, title, set)
		}
	}
	if _, set := dnsRuleSet("absent"); set != "" {
		t.Fatal("unrecognized counter should have no nft set")
	}
	old := dpiRoutes.hints
	dpiRoutes.hints = nil
	t.Cleanup(func() { dpiRoutes.hints = old })
	obs := lanObservation{IP: ip, Interface: "lan0", LinkMAC: "02:11:22:33:44:55", packets: 4}
	storeLANObservations([]lanObservation{obs}, 1, now)
	owners := dpiSourceOwners(rt, zones, nil, now)
	if owners[ip] == "" {
		t.Fatal("no LAN owner")
	}
	id, reply := uint32(12), true
	row := flowRow{Source: ip, Destination: "198.51.100.10", Protocol: "udp", DestinationPort: 443, ConntrackID: &id, SeenReply: &reply, Mark: 0x00140000}
	learn := func(iface string) bool {
		return updateDPIRouteHints([]flowRow{row}, map[dpiRowKey]dpiObservation{dpiKey(row): {Source: iface, Last: now, Flow: flowRow{Application: "Discord"}}}, owners, true, now)
	}
	if learn("lan1") || learn(wgMod.iface()) || !learn("lan0") {
		t.Fatal("did not enforce ingress identity")
	}
	match := dpiMatches("discord", owners, now)
	if len(match) != 1 || !strings.Contains(match[0].expression, `iifname "lan0" ether saddr 02:11:22:33:44:55`) {
		t.Fatal(match)
	}
	if len(dpiMatches("discord", dpiSourceOwners(rt, nil, nil, now), now)) > 0 {
		t.Fatal("removed zone")
	}
	obs.LinkMAC = "02:11:22:33:44:66"
	storeLANObservations([]lanObservation{obs}, 1, now)
	if len(dpiMatches("discord", dpiSourceOwners(rt, zones, nil, now), now)) > 0 {
		t.Fatal("new host inherited old label")
	}
}

func connectLANFixture(t *testing.T, iface, local, remote string) string {
	pid := kernelNamespace(t)
	kernelCommand(t, "ip", "link", "add", iface, "type", "veth", "peer", "name", "peer0")
	kernelCommand(t, "ip", "link", "set", "peer0", "netns", pid)
	kernelCommand(t, "ip", "addr", "add", local+"/24", "dev", iface)
	kernelCommand(t, "ip", "link", "set", iface, "up")
	runIP := func(args ...string) { kernelCommand(t, append([]string{"nsenter", "-t", pid, "-n", "ip"}, args...)...) }
	runIP("addr", "add", remote+"/24", "dev", "peer0")
	runIP("link", "set", "peer0", "up")
	runIP("route", "add", "default", "via", local)
	return pid
}

// Both ingress paths use veth pairs. This exercises the actual Linux policy,
// forwarding, source NAT and replies, independently of WG encryption.
func TestLANWGParityIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt, oldHints := S, Sim, DataDir, gatewayConfig.values, Mods, wgMod.d, rt, dpiRoutes.hints
	t.Cleanup(func() {
		S, Sim, DataDir, gatewayConfig.values, Mods, wgMod.d, rt, dpiRoutes.hints = oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt, oldHints
	})
	S, Sim, DataDir = realSys{}, false, t.TempDir()
	gatewayConfig.values = map[string]string{"net.wan": "out0", "net.pinFlows": "true", "flows.enabled": "true", "flows.eventsEnabled": "true", "flows.dpiEnabled": "true", ingressConfigKey: `[{"interface":"lan0","role":"lan","sources":["192.168.111.0/24"]}]`}
	direct := &flowTestExit{id: "direct", iface: "out0", mark: 0x14}
	direct.setSt(0, true, "up", "")
	Mods = []Module{direct, &flowTestExit{id: "block", mark: 0x1f}}
	const lan, wg, dest = "192.168.111.2", "10.253.0.2", "203.0.113.2"
	wgMod.d = wgData{Priv: "loaded", Clients: []*WgClient{{IP: wg, Pub: "peer"}}}
	lanPID := connectLANFixture(t, "lan0", "192.168.111.1", lan)
	wgPID := connectLANFixture(t, wgMod.iface(), "10.253.0.1", wg)
	server := connectLANFixture(t, "out0", "203.0.113.1", dest)
	kernelCommand(t, "sysctl", "-w", "net.ipv4.ip_forward=1")
	rt = serviceTestModel(routeService{Name: "Test", Addresses: []string{dest}, Ports: []string{"tcp:30902"}})
	rt.Clients[lan] = "p1"
	rt.Profiles[0].Rules = append([]Rule{{ID: "dpi", Match: "dpi:discord", Exit: "direct"}}, rt.Profiles[0].Rules...)
	zones, _ := configuredIngress()
	load := func() {
		script, _ := Compile()
		if out, code := S.Run(4*time.Second, script, "nft", "-f", "-"); code != 0 {
			t.Fatalf("nft: %s", out)
		}
	}
	load()
	_, next := kernelPython(t, server, `import socket,select
s=socket.socket()
s.bind(('203.0.113.2',30902))
s.listen()
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
u.bind(('203.0.113.2',30901))
print('ready')
while True:
 for sock in select.select([s,u],[],[],10)[0]:
  if sock is s:
   conn,addr=s.accept()
   with conn: conn.sendall(addr[0].encode())
  else:
   data,addr=u.recvfrom(1024)
   u.sendto(addr[0].encode(),addr)`)
	if next() != "ready" {
		t.Fatal("server unavailable")
	}
	tcp := func(pid string) {
		kernelCommand(t, "nsenter", "-t", pid, "-n", "python3", "-c", `import socket
with socket.create_connection(('203.0.113.2',30902),2) as s:
 assert s.recv(64)==b'203.0.113.1'`)
	}
	tcp(lanPID)
	tcp(wgPID)
	out, code := run("nft", "-j", "list", "table", "inet", "vpnguard")
	if code != 0 {
		t.Fatal(out)
	}
	now := time.Now()
	storeLANObservations(readLANObservations(out), 1, now)
	owners := dpiSourceOwners(rt, zones, wgMod.Clients(), now)
	if owners[lan] == "" || owners[wg] == "" {
		t.Fatal("missing packet evidence", owners)
	}
	dpiRoutes.hints = map[dpiRouteKey]dpiRouteHint{}
	for _, ip := range []string{wg, lan} {
		dpiRoutes.hints[dpiRouteKey{ip, dest, "udp", 30901}] = dpiRouteHint{label: "discord", owner: owners[ip], expires: now.Add(dpiRouteTTL)}
	}
	load()
	for _, pid := range []string{lanPID, wgPID} {
		tcp(pid)
		kernelCommand(t, "nsenter", "-t", pid, "-n", "python3", "-c", `import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.settimeout(2)
 s.sendto(b'x',('203.0.113.2',30901))
 assert s.recv(64)==b'203.0.113.1'`)
	}
	out, code = run("nft", "-j", "list", "table", "inet", "vpnguard")
	if code != 0 {
		t.Fatal(out)
	}
	rows, _, err := parseRuleCounts(out, ruleLabels(), &zapretTraffic{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"p1_call", "p1_dpi"} {
		var count uint64
		for _, row := range rows {
			if row.Tag == key && row.Packets != nil {
				count = *row.Packets
			}
		}
		if count != 2 {
			t.Errorf("%s matched %d packets, expected both inputs", key, count)
		}
	}

	// Check read-only policy replay against the installed classifier on
	// both inputs. Use the same destination as the live service above.
	for _, src := range []string{lan, wg} {
		id := uint32(100)
		row := flowRow{Source: src, Destination: dest, Protocol: "tcp", SourcePort: 30001, DestinationPort: 30902, ConntrackID: &id}
		view := &flowModule{rows: []flowRow{row}, at: time.Now()}
		result, err := view.inspect(row)
		if err != nil || !strings.Contains(result.Current, "Phone") {
			t.Fatalf("inspect %s: %+v %v", src, result, err)
		}
	}

	// Swap opposite decisions for the same service, then exercise personal
	// exceptions on each input without changing the other client's profile.
	rt.Profiles = append(rt.Profiles, Profile{ID: "p2", Name: "Restricted", Rules: []Rule{
		{ID: "call", Match: "service:office", Exit: "block"}, {ID: "all", Last: true, Exit: "direct"},
	}})
	denied := func(pid string) {
		kernelCommand(t, "nsenter", "-t", pid, "-n", "python3", "-c", `import socket
try:
 socket.create_connection(('203.0.113.2',30902),0.4)
except TimeoutError:
 pass
else:
 raise AssertionError('profile did not block the service')`)
	}
	for _, pair := range [][4]string{{lan, lanPID, wg, wgPID}, {wg, wgPID, lan, lanPID}} {
		allowed, allowPID, blocked, blockPID := pair[0], pair[1], pair[2], pair[3]
		rt.Clients[allowed], rt.Clients[blocked] = "p1", "p2"
		rt.Overrides = map[string][]Rule{}
		load()
		tcp(allowPID)
		denied(blockPID)
		rt.Overrides[blocked] = []Rule{{ID: "personal", Match: "service:office", Exit: "direct"}}
		rt.Overrides[allowed] = []Rule{{ID: "personal", Match: "service:office", Exit: "block"}}
		load()
		tcp(blockPID)
		denied(allowPID)
	}

	// Remove static coverage. Only the client with two verified service
	// observations may use the learned endpoint, even in a shared profile.
	rt = serviceTestModel(routeService{Name: "Voice", LearnDPI: "Discord", Domains: []string{"voice.invalid"}, Ports: []string{"tcp:30902"}})
	rt.Clients[lan] = "p1"
	for _, pair := range [][3]string{{lan, lanPID, wgPID}, {wg, wgPID, lanPID}} {
		client, allow, deny := pair[0], pair[1], pair[2]
		key := dpiRouteKey{client, dest, "tcp", 30902}
		observed := time.Now().Truncate(time.Second)
		hint := dpiRouteHint{"tls.discord", owners[client], observed.Add(dpiRouteTTL), false}
		learnedServices.update(rt, zones, serviceTestSamples(key, hint, observed), map[dpiRouteKey]dpiRouteHint{key: hint}, observed)
		load()
		tcp(allow)
		denied(deny)
	}

	// With no matching static address, verify an ML condition on both
	// ingress types. Both exits are direct, so check the actual nft counters.
	gatewayConfig.values[behaviorKey] = "true"
	rt.Services["office"] = routeService{Name: "Voice", LearnDPI: "Discord", RouteML: true, Domains: []string{"voice.invalid"}, Ports: []string{"tcp:30902"}}
	rt.Profiles[0].Rules[1].Exit = "direct"
	learnedServices.idle(time.Now())
	defer learnedServices.clearML()
	for _, client := range []string{lan, wg} {
		key := dpiRouteKey{client, dest, "tcp", 30902}
		observed := time.Now().Truncate(time.Second)
		hint := dpiRouteHint{"unknown", owners[client], observed.Add(dpiRouteTTL), true}
		class := mlClass{mlScope(rt, zones, key, owners[client]), "Discord"}
		view := &behaviorView{validated: map[mlClass]int{class: 3}, predictions: map[string]string{}, strong: map[string]mlClass{}}
		var samples []dpiSample
		for _, id := range []string{"a", "b", "c"} {
			view.predictions[id] = "Discord"
			view.strong[id] = class
			f := behaviorSample(id, "", observed, 150).example.Features
			samples = append(samples, dpiSample{key, hint, dpiObservation{generation: id, features: &f}})
		}
		if !learnedServices.updateML(rt, zones, owners, samples, map[dpiRouteKey]dpiRouteHint{key: hint}, view, true, observed) {
			t.Fatal("missing ML activation")
		}
		load()
		tcp(lanPID)
		tcp(wgPID)
		out, code := run("nft", "-j", "list", "table", "inet", "vpnguard")
		if code != 0 {
			t.Fatal(out)
		}
		rows, _, err := parseRuleCounts(out, ruleLabels(), &zapretTraffic{})
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]uint64{}
		for _, row := range rows {
			if row.Packets != nil {
				counts[row.Tag] += *row.Packets
			}
		}
		if counts["p1_call"] != 1 || counts["p1_all"] != 1 {
			t.Fatalf("ML client %s, counters %v", client, counts)
		}
	}

}

func TestLANConflictExpiresPerMAC(t *testing.T) {
	setup(t)
	now := time.Now().Truncate(time.Second)
	const key = "lan0/192.168.201.50"
	a := lanObservation{IP: "192.168.201.50", Interface: "lan0", LinkMAC: "02:00:00:00:00:01", packets: 1}
	b := a
	b.LinkMAC = "02:00:00:00:00:02"
	record := func(s int, rows ...lanObservation) lanObservation {
		storeLANObservations(rows, 1, now.Add(time.Duration(s)*time.Second))
		return lanObservationsAt(now.Unix() + int64(s))[key]
	}
	record(0, a)
	if !record(1, a, b).Conflict {
		t.Fatal("two recent MACs must conflict")
	}
	b.packets++
	if !record(70, b, a).Conflict {
		t.Fatal("conflict expired too early")
	}
	// A persisted conflict must survive reload, without extending on every packet from B.
	lanDiscovery.Lock()
	lanDiscovery.rows = nil
	lanDiscovery.Unlock()
	b.packets++
	if !record(90, b).Conflict {
		t.Fatal("lost conflict on reload")
	}
	zones := []IngressZone{{Interface: "lan0", Role: "lan", Sources: []string{"192.168.201.0/24"}}}
	if dpiSourceOwners(rt, zones, nil, now.Add(90*time.Second))[a.IP] != "" {
		t.Fatal("nDPI accepted conflicting identities")
	}
	if owner := dpiSourceOwners(rt, zones, nil, now.Add(91*time.Second))[a.IP]; owner != "lan:lan0/"+b.LinkMAC {
		t.Fatalf("nDPI did not pick the sole recent address after expiry: %s", owner)
	}
	b.packets++
	if row := record(91, b); row.Conflict || row.LinkMAC != b.LinkMAC || row.First != now.Unix() {
		t.Fatalf("stale DHCP owner still conflicts: %+v", row)
	}
	remaining := int64(lanSetSeconds - 100)
	a.remaining = &remaining
	if row := record(100, b, a); row.Conflict || row.LinkMAC != b.LinkMAC || row.Last != now.Unix()+91 {
		t.Fatalf("old sample displaced newer binding: %+v", row)
	}
	a.remaining = nil
	a.packets++
	if !record(101, a, b).Conflict {
		t.Fatal("missed renewed conflict")
	}
}

func TestLANCurrentNeighbourAndPinnedMAC(t *testing.T) {
	setup(t)
	now := time.Now()
	const ip, key = "192.168.201.50", "lan0/192.168.201.50"
	zones := []IngressZone{{Interface: "lan0", Role: "lan", Sources: []string{"192.168.201.0/24"}}}
	a := lanObservation{IP: ip, Interface: "lan0", LinkMAC: "02:00:00:00:00:01", packets: 1}
	storeLANObservations([]lanObservation{a}, 1, now.Add(-2*time.Minute))
	n := lanObservation{IP: ip, Interface: "lan0", LinkMAC: "02:00:00:00:00:02", Last: now.Unix(), activity: "neighbor"}
	lanDiscovery.Lock()
	lanDiscovery.reachable = map[string]lanObservation{key: n}
	lanDiscovery.Unlock()
	obs := lanPresence(zones, nil, now.Unix())[key]
	if obs.LinkMAC != n.LinkMAC || obs.Conflict || lanObservationsAt(now.Unix())[key].LinkMAC != a.LinkMAC {
		t.Errorf("stale packet or persisted ARP identity: %+v", obs)
	}
	lanDiscovery.Lock()
	lanDiscovery.reachable = nil
	lanDiscovery.Unlock()
	traffic := map[string]ingressClientTraffic{ip: {Last: now.Unix()}}
	if current := lanPresence(zones, traffic, now.Unix())[key]; current.LinkMAC != "" {
		t.Fatalf("IP-only traffic revived an expired MAC: %+v", current)
	}
	pinned := lanObject{Type: "device", Interface: "lan0", MAC: a.LinkMAC}
	rt.LAN = map[string]lanObject{ip: pinned}
	v := lanDeviceViewContext{model: rt, zones: zones, topology: currentLANTopology(zones), now: now}
	if row := v.device(n, ip, "lan0", pinned, true); !row.Conflict || row.Access != "mac-mismatch" {
		t.Errorf("pinned mismatch shown as allowed: %+v", row)
	}
}
