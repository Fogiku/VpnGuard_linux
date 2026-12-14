package main

import (
	"encoding/json"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAuditKernelSelectorsAndObservation(t *testing.T) {
	setup(t)
	plan := compiledRoutes{beforeNFT: [][]string{{"route", "replace", "default", "dev", "vpn0", "table", "101"}, {"rule", "add", "fwmark", "0x11", "lookup", "101", "priority", "1101"}}}
	rule := "1101: from all fwmark 0x11 lookup 101"
	route := "default dev vpn0 table 101"
	if err := verifyRouteSelectors(plan, rule, route); err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{"", route + " linkdown", "default via 10.1.1.1 dev vpn0 table 101", route + "\n" + route} {
		if verifyRouteSelectors(plan, rule, old) == nil {
			t.Fatal(old)
		}
	}
	if verifyRouteSelectors(plan, rule+"\n"+rule, route) == nil {
		t.Fatal("duplicate selector")
	}
	if cmds, err := missingRouteCommands(plan, "", ""); err != nil || len(cmds) != 2 || cmds[0][0] != "route" {
		t.Fatal(cmds, err)
	}
	rev := routeCounterRevision.Load()
	if err := checkObservation(t.Context(), rev); err != nil {
		t.Fatal(err)
	}
	if checkObservation(t.Context(), rev+1) == nil {
		t.Fatal("stale observation")
	}
	if err := saveJSON(routePendingFile, map[string]string{}); err != nil || checkObservation(t.Context(), rev) == nil {
		t.Fatal("in-flight change", err)
	}
}

func TestAuditHealthRegistry(t *testing.T) {
	setup(t)
	for mask := 0; mask < 8; mask++ {
		visible := 6
		for i, key := range []string{"awg", "meduza", "zapret"} {
			if mask&(1<<i) != 0 {
				gatewayConfig.values[key+".enabled"] = "false"
				visible--
				if key == "zapret" {
					visible--
				}
			} else {
				delete(gatewayConfig.values, key+".enabled")
			}
		}
		state := buildPageState("health", 0, "")
		r := state["routeRegistry"].(map[string]any)
		if r["version"] != 1 || !slices.Equal(r["resources"].([]routeResource), legacyRouteResources()) || !slices.Equal(state["routeResources"].([]routeResource), legacyRouteResources()) {
			t.Fatal(mask, r)
		}
		panel := buildPageState("routes", 0, "")
		if len(panel["routeResources"].([]routeResource)) != visible || panel["routeRegistry"] != nil {
			t.Fatal("recovery data leaked into editor")
		}
	}
}

func TestAuditStoredRouteMigration(t *testing.T) {
	setup(t)
	m := defaultRoutes()
	m.Profiles[0].ID = "global"
	m.Profiles[0].Rules[1].Exit = "global"
	m.Clients["192.168.10.8"] = "global"
	m.LAN = map[string]lanObject{"192.168.10.10": {Type: "device", Interface: "lan0", Profile: "global"}}
	if validateRoutes(&m) == nil || validateRouteEdits(m) == nil {
		t.Fatal("reserved ID accepted")
	}
	if err := saveJSON("routes.json", m); err != nil {
		t.Fatal(err)
	}
	if err := loadRoutes(); err != nil {
		t.Fatal(err)
	}
	var disk Routes
	if !loadJSON("routes.json", &disk) || disk.Profiles[0].ID != "global" {
		t.Fatal("read-only check mutated disk")
	}
	if err := saveJSON(releasePendingFile, map[string]string{"version": "next"}); err != nil {
		t.Fatal(err)
	}
	if err := readRoutes(true); err != nil || rt.Profiles[0].ID == "global" || !loadJSON("routes.json", &disk) || disk.Profiles[0].ID != "global" {
		t.Fatal("migration interfered with guarded update", err)
	}
	if err := os.Remove(filepath.Join(DataDir, releasePendingFile)); err != nil {
		t.Fatal(err)
	}
	if err := readRoutes(true); err != nil {
		t.Fatal(err)
	}
	backup, _ := filepath.Glob(filepath.Join(DataDir, "routes-before-global-*.json"))
	if len(backup) != 1 || rt.Profiles[0].ID == "global" || rt.Clients["192.168.10.8"] != rt.Profiles[0].ID || rt.LAN["192.168.10.10"].Profile != rt.Profiles[0].ID || rt.Profiles[0].Rules[1].Exit != "global" {
		t.Fatal(rt)
	}
	bad := defaultRoutes()
	bad.Profiles[0].Rules[0].Preset = "retired"
	if err := saveJSON("routes.json", bad); err != nil {
		t.Fatal(err)
	}
	if loadRoutes() == nil || validateRouteEdits(bad) == nil {
		t.Fatal("retired preset accepted")
	}
}

func TestAuditDNSCheckpoint(t *testing.T) {
	transactionSetup(t)
	old := routingDNS
	t.Cleanup(func() { routingDNS = old })
	ip := "192.0.2.1"
	routingDNS = newDNSEngine(func(q []byte) ([]byte, error) { return dnsTestResponse(q, dnsTestA("x.office.test", ip, 300)), nil })
	model := serviceTestModel(routeService{Name: "Office", Domains: []string{"office.test"}, Addresses: []string{ip}})
	if setRoutesRevision(model, "", "") == nil || hasRoutePending() {
		t.Fatal("missing revision accepted")
	}
	if err := setRoutes(model); err != nil {
		t.Fatal(err)
	}
	q, _ := dnsRequest("x.office.test")
	check := func(want dnsmessage.RCode) {
		t.Helper()
		msg, err := dnsQuestion(routingDNS.serve(q, dnsApplyAnswer), true)
		if err != nil || msg.RCode != want {
			t.Fatal(err, msg.RCode, want)
		}
	}
	check(0)
	ip = "192.0.2.2"
	check(dnsmessage.RCodeServerFailure)
	if err := confirmRouteChange(pendingRouteView().ID); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(DataDir, routeLastFile))
	if err != nil {
		t.Fatal(err)
	}
	check(0)
	ip = "192.0.2.3"
	check(0)
	after, err := os.ReadFile(filepath.Join(DataDir, routeLastFile))
	if err != nil || string(before) != string(after) || !strings.Contains(applied, ip) {
		t.Fatal("DNS replaced undo checkpoint", err)
	}
	// Reload the persisted policy, dropping in-memory undo state.
	previousState = nil
	updateUndoDescription(nil)
	if err := readRoutes(true); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(); err != nil || len(rt.Services) != 0 {
		t.Fatal(err, rt.Services)
	}
}

func TestAuditScopedResolvers(t *testing.T) {
	for _, lan := range []bool{false, true} {
		t.Run(fmt.Sprint(lan), func(t *testing.T) {
			transactionSetup(t)
			old := routingDNS
			t.Cleanup(func() { routingDNS = old })
			e := newDNSEngine(nil)
			routingDNS = e
			peers := wgMod.Clients()
			a, b, iface := peers[0].IP, peers[1].IP, ""
			if lan {
				gatewayConfig.values["modules.wg"] = "false"
				gatewayConfig.values["net.wan"] = "eth0"
				gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"lan","sources":["192.168.201.0/24"]}]`
				a, b, iface = "192.168.201.5", "192.168.201.6", "lan0"
			}
			resolver := secureResolver{Transport: "doh", Address: "192.0.2.53:443", ServerName: "resolver.example", Egress: "direct"}
			settings, _ := json.Marshal(secureDNSSettings{Clients: map[string]secureResolver{a: resolver, b: resolver}})
			gatewayConfig.values["dns.secureResolvers"] = string(settings)
			m := serviceTestModel(routeService{Name: "Office", Domains: []string{"office.test"}})
			m.Profiles = append(m.Profiles, Profile{ID: "p2", Name: "two", Rules: []Rule{{ID: "end", Last: true, Exit: "direct"}}})
			m.Clients[a] = "p1"
			m.Clients[b] = "p2"
			rt = m
			e.watchServices(m)
			q, _ := dnsRequest("x.office.test")
			if answer, err := dnsQuestion(e.servePeerOn(q, nil, net.ParseIP(b), iface), true); err != nil || answer.RCode != 0 || len(e.private) > 0 {
				t.Fatal("unrelated rule blocked private resolver", err, answer.RCode)
			}
			m.Profiles[1].Rules = []Rule{{ID: "other", Match: "service:office", Exit: "block"}, {ID: "end", Last: true, Exit: "direct"}}
			e.watchServices(m)
			for i, ip := range []string{a, b} {
				reply, err := dnsQuestion(e.serveWithResolver(q, dnsApplyAnswer, func(q []byte) ([]byte, error) {
					return dnsTestResponse(q, dnsTestA("x.office.test", fmt.Sprintf("192.0.2.%d", i+1), 60)), nil
				}, &peerDNSContext{ip: ip, iface: iface, resolver: resolver}, e.queryGeneration()), true)
				if err != nil || reply.RCode != 0 {
					t.Fatal(ip, err, reply.RCode)
				}
			}
			if len(e.entries) != 0 || len(e.private) != 2 {
				t.Fatal("mixed DNS caches")
			}
			zones, _ := configuredIngress()
			prefixes := profileRulePrefixes(m, zones)
			if !slices.Contains(prefixes["p1"], privateRulePrefix(a, "p1")) || slices.Contains(prefixes["p2"], privateRulePrefix(a, "p1")) {
				t.Fatal("counters not scoped", prefixes)
			}
			if !lan {
				peers[0].Pub = "reassigned"
				if _, ok := snapshotServices(m, zones, peers).private[a]; ok {
					t.Fatal("replacement client inherited DNS")
				}
			}
			for _, pair := range [][3]string{{a, "p1_call", "192.0.2.1"}, {b, "p2_other", "192.0.2.2"}} {
				set := routeAddressSet("private/" + pair[0] + "/" + pair[1])
				if !strings.Contains(applied, "ip saddr "+pair[0]+" ip daddr @"+set+" ") || !strings.Contains(applied, "set "+set+" { type ipv4_addr; flags interval; auto-merge; elements = { "+pair[2]+" } }") {
					t.Fatal("wrong client scope", pair)
				}
			}
		})
	}
}

func TestAuditExactAndSuffixSnapshot(t *testing.T) {
	setup(t)
	old := routingDNS
	t.Cleanup(func() { routingDNS = old })
	e := newDNSEngine(nil)
	routingDNS = e
	m := serviceTestModel(routeService{Name: "Office", Domains: []string{"office.test"}})
	m.Services["exact"] = routeService{Name: "Exact", Domains: []string{"full:x.office.test"}}
	m.Profiles[0].Rules = append([]Rule{{ID: "exact", Match: "service:exact", Exit: "direct"}}, m.Profiles[0].Rules...)
	for i, host := range []string{"x.office.test", "sub.x.office.test"} {
		e.entries[host] = dnsEntry{Addresses: map[string]time.Time{fmt.Sprintf("192.0.2.%d", i+1): time.Now().Add(time.Minute)}}
	}
	s := snapshotServices(m, nil, nil)
	if !slices.Equal(s.shared["exact"], []string{"192.0.2.1"}) || len(s.shared["office"]) != 2 {
		t.Fatal(s.shared)
	}
}

func TestAuditDNSGenerationAndOverlaps(t *testing.T) {
	setup(t)
	e := newDNSEngine(nil)
	m := serviceTestModel(routeService{Name: "Office", Domains: []string{"office.test"}})
	m.Profiles = append(m.Profiles, Profile{ID: "p2", Rules: []Rule{{ID: "raw", Match: "office.test", Exit: "direct"}}})
	m.Clients["192.168.10.12"] = "p2"
	e.watchServices(m)
	e.tracked["office.test"] = time.Now()
	peer := peerDNSContext{ip: "192.168.10.11"}
	if e.peerBlockedLocked(peer, "x.office.test") || !e.peerBlockedLocked(peerDNSContext{ip: "192.168.10.12"}, "x.office.test") {
		t.Fatal("raw DNS scopes leaked")
	}
	q, _ := dnsRequest("x.office.test")
	reply, err := dnsQuestion(e.serveWithResolver(q, nil, func(q []byte) ([]byte, error) {
		e.watchServices(defaultRoutes())
		return dnsTestResponse(q, dnsTestA("x.office.test", "192.0.2.1", 30)), nil
	}, &peer, e.queryGeneration()), true)
	if err != nil || reply.RCode != dnsmessage.RCodeServerFailure || len(e.private) != 0 {
		t.Fatal("stale policy answered", err, reply.RCode)
	}
	s := serviceSnapshot{shared: resolvedServices{"office": {"192.0.2.2"}, "second": {"192.0.2.2", "192.0.2.2"}}, private: map[string]resolvedServices{peer.ip: {"office": {"192.0.2.2"}, "second": {"192.0.2.1"}}}}
	if pairs := s.overlaps(); !slices.Equal(pairs["common"]["office"], []string{"second"}) || len(pairs[peer.ip]) != 0 {
		t.Fatal(pairs)
	}
}

func TestAuditScopedDNSIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	setup(t)
	old := routingDNS
	t.Cleanup(func() { routingDNS = old })
	e := newDNSEngine(nil)
	routingDNS = e
	gatewayConfig.values["wg.iface"] = "lo"
	const a, b = "10.99.0.2", "10.99.0.3"
	wgMod.d.Clients = []*WgClient{{IP: a, Pub: "A"}, {IP: b, Pub: "B"}}
	resolver := secureResolver{Transport: "doh", Address: "192.0.2.53:443", ServerName: "resolver.example", Egress: "direct"}
	settings, _ := json.Marshal(secureDNSSettings{Clients: map[string]secureResolver{a: resolver, b: resolver}})
	gatewayConfig.values["dns.secureResolvers"] = string(settings)
	rt = serviceTestModel(routeService{Name: "Office", Domains: []string{"office.test"}})
	rt.Profiles[0].Rules[1].Exit = "direct"
	rt.Profiles = append(rt.Profiles, Profile{ID: "p2", Name: "two", Rules: []Rule{{ID: "other", Match: "service:office", Exit: "zapret"}, {ID: "end", Last: true, Exit: "direct"}}})
	rt.Clients[a] = "p1"
	rt.Clients[b] = "p2"
	e.watchServices(rt)
	want := map[string]string{}
	for i, peer := range wgMod.Clients() {
		now := e.now()
		entry := dnsEntry{Seen: now, Addresses: map[string]time.Time{fmt.Sprintf("127.0.0.%d", i+4): now.Add(time.Minute)}}
		if !e.learnPrivate(peerDNSContext{ip: peer.IP, owner: peer.Pub, resolver: resolver}, "office.test", entry, e.queryGeneration()) {
			t.Fatal(peer.IP)
		}
		id := rt.Clients[peer.IP]
		for _, rule := range rt.Profiles[i].Rules {
			key := safeRuleTag(privateRulePrefix(peer.IP, id) + "_" + rule.ID)
			want[key] = key
		}
	}
	script, _ := Compile()
	sim := S
	S = realSys{}
	defer func() { S = sim }()
	kernelCommand(t, "ip", "link", "set", "lo", "up")
	for _, ip := range []string{a, b} {
		kernelCommand(t, "ip", "addr", "add", ip+"/32", "dev", "lo")
	}
	if out, code := S.Run(5*time.Second, script, "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	kernelCommand(t, "python3", "-c", `import socket
for source in ("10.99.0.2","10.99.0.3"):
    for target in ("127.0.0.4","127.0.0.5"):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
            sender.bind((source,0))
            sender.sendto(b'x',(target,30901))`)
	out, code := run("nft", "-j", "list", "table", "inet", "vpnguard")
	rows, _, err := parseRuleCounts(out, want, &zapretTraffic{})
	if code != 0 || err != nil {
		t.Fatal(err, out)
	}
	for _, row := range rows {
		if _, ok := want[row.Tag]; ok && row.Packets != nil && *row.Packets == 1 {
			delete(want, row.Tag)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing service or fallback hits %v, got %v", want, rows)
	}
}

func TestAuditProtectLiveDNS(t *testing.T) {
	setup(t)
	e := newDNSEngine(nil)
	now := time.Unix(10000, 0)
	e.now = func() time.Time { return now }
	e.watchServices(serviceTestModel(routeService{Name: "Office", Domains: []string{"office.test"}}))
	for i := 0; i <= 512; i++ {
		host := fmt.Sprintf("n%d.office.test", i)
		q, _ := dnsRequest(host)
		answer, _ := dnsQuestion(dnsTestResponse(q, dnsTestA(host, "192.0.2.1", 300)), true)
		if e.learn(answer, e.generation, "test") != (i < 512) {
			t.Fatal(i)
		}
		now = now.Add(time.Millisecond)
	}
	if e.capacityFailures != 1 || len(e.entries["n0.office.test"].Addresses) != 1 {
		t.Fatal("live record displaced")
	}
	now = now.Add(301 * time.Second)
	e.refresh()
	q, _ := dnsRequest("new.office.test")
	for i := 1; i <= 65; i++ {
		answer, _ := dnsQuestion(dnsTestResponse(q, dnsTestA("new.office.test", fmt.Sprintf("192.0.2.%d", i), 30)), true)
		if e.learn(answer, e.generation, "test") != (i <= 64) {
			t.Fatal(i)
		}
	}
	if len(e.entries["new.office.test"].Addresses) != 64 {
		t.Fatal("partial update")
	}
}

func TestAuditCatalogVersion(t *testing.T) {
	setup(t)
	first := currentCatalog()
	if first != currentCatalog() {
		t.Fatal("catalog regenerated")
	}
	gatewayConfig.values["flows.catalog"] = "Office | full:chat.discord.com"
	second := currentCatalog()
	if first == second || first.version == second.version || second.custom.service("chat.discord.com") != "Office" || first.custom.service("chat.discord.com") != "" {
		t.Fatal("stale catalog")
	}
}
func BenchmarkAuditPanel(b *testing.B) {
	setup(b)
	for _, page := range []string{"home", "health", "routes", "route-services", "flows"} {
		b.Run(page, func(b *testing.B) {
			var out []byte
			for i := 0; i < b.N; i++ {
				out, _ = json.Marshal(buildPageState(page, 0, ""))
			}
			b.ReportMetric(float64(len(out)), "response-B")
		})
	}
	b.Run("templates", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_ = serviceTemplates()
		}
	})
}
func BenchmarkAuditCatalog(b *testing.B) {
	setup(b)
	old := routingDNS
	b.Cleanup(func() { routingDNS = old })
	routingDNS = newDNSEngine(nil)
	for i := 0; i < 512; i++ {
		routingDNS.entries[fmt.Sprintf("node%d.site%d.test", i, i%16)] = dnsEntry{Addresses: map[string]time.Time{fmt.Sprintf("198.18.%d.%d", i/254, i%254+1): time.Now().Add(time.Hour)}}
	}
	for _, n := range []int{1, 16, 64} {
		r := defaultRoutes()
		r.Services = map[string]routeService{}
		r.Profiles[0].Rules = nil
		for i := 0; i < n; i++ {
			key := fmt.Sprintf("site%d", i)
			r.Services[key] = routeService{Name: key, Domains: []string{key + ".test"}}
			r.Profiles[0].Rules = append(r.Profiles[0].Rules, Rule{ID: key, Match: "service:" + key, Exit: "direct"})
		}
		r.Profiles[0].Rules = append(r.Profiles[0].Rules, Rule{ID: "fallback", Exit: "block", Last: true})
		reg := routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}
		peers := wgMod.Clients()
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = compileRouteModel(reg, r, peers)
			}
		})
	}
}
