package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRouteServiceTemplates(t *testing.T) {
	setup(t)
	gatewayConfig.values["flows.catalog"] = "Office | full:chat.example.org\nDiscord | custom.example.org"
	templates := serviceTemplates()
	if err := validateServices(templates); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, s := range templates {
		switch s.Name {
		case "Office":
			found[s.Name] = slices.Equal(s.Domains, []string{"full:chat.example.org"})
		case "Discord":
			found[s.Name] = slices.Contains(s.Domains, "custom.example.org") && slices.Contains(s.Domains, "discord.com")
		case "YouTube":
			found[s.Name] = slices.Contains(s.Domains, "googlevideo.com")
		case "Telegram":
			found[s.Name] = slices.Contains(s.Addresses, "149.154.160.0/20")
		}
	}
	if len(found) != 4 {
		t.Fatal(found)
	}
	for name, ok := range found {
		if !ok {
			t.Error(name)
		}
	}
}

func serviceTestModel(s routeService) Routes {
	r := defaultRoutes()
	r.Services = map[string]routeService{"office": s}
	r.Profiles[0].Rules = []Rule{{ID: "call", Title: "Phone", Match: "service:office", Exit: "direct"}, {ID: "all", Last: true, Exit: "block"}}
	return r
}

func TestRouteServiceValidation(t *testing.T) {
	setup(t)
	for _, s := range []routeService{
		{Name: "Empty", Ports: []string{"tcp:443"}},
		{Name: "Bad", Domains: []string{"a..test"}},
		{Name: "Bad", Domains: []string{"full:*.example.org"}},
		{Name: "Bad", Addresses: []string{"192.0.2.1/24"}},
		{Name: "Bad", Addresses: []string{"203.0.113.1,udp:4"}},
		{Name: "Bad", Addresses: []string{"::1"}},
		{Name: "Bad", Addresses: []string{"192.0.2.1"}, Ports: []string{"udp:55000-42"}},
		{Name: "Bad", Domains: []string{"a.test"}, Ports: []string{"tcp:65536"}},
	} {
		r := serviceTestModel(s)
		if validateRoutes(&r) == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	model := serviceTestModel(routeService{Name: "Office", Domains: []string{"a.test"}, Addresses: []string{"192.0.2.0/24"}})
	if err := validateRoutes(&model); err != nil {
		t.Fatal(err)
	}
	model.Profiles[0].Rules = slices.Insert(model.Profiles[0].Rules, 1, Rule{ID: "dup", Match: "192.0.2.0/24 a.test", Exit: "block"})
	if validateRouteEdits(model) == nil {
		t.Fatal("duplicate flattened condition accepted")
	}
	model.Profiles[0].Rules = model.Profiles[0].Rules[1:]
	model.Overrides["10.0.0.2"] = []Rule{{ID: "off", Exit: "block", Disabled: true, Match: "service:office"}}
	delete(model.Services, "office")
	if validateRoutes(&model) == nil {
		t.Fatal("deleted service used by disabled personal rule")
	}
}

func TestRouteServicePassiveDNS(t *testing.T) {
	setup(t)
	old := routingDNS
	t.Cleanup(func() { routingDNS = old })
	now := time.Unix(15000, 0)
	queries := 0
	e := newDNSEngine(func(packet []byte) ([]byte, error) {
		queries++
		req, _ := dnsQuestion(packet, false)
		host := dnsName(req.Questions[0].Name.String())
		return dnsTestResponse(packet, dnsTestA(host, "203.0.113.7", 30)), nil
	})
	routingDNS = e
	e.now = func() time.Time { return now }
	s := routeService{Name: "Call", Domains: []string{"voice.example.org", "full:login.example.org"}, Ports: []string{"udp:5000-5100", "tcp:443"}}
	rt = serviceTestModel(s)
	e.watchServices(rt)
	if !e.watchedLocked("login.example.org") || e.watchedLocked("foo.login.example.org") || e.watchedLocked("notvoice.example.org") {
		t.Fatal("incorrect exact/suffix semantics")
	}
	plan := compileRoutesForTest(t)
	if queries != 0 || len(plan.missingDNS) == 0 || strings.Contains(plan.nft, "udp dport 5000-5100") {
		t.Fatal("missing DNS widened match or started a bulk lookup")
	}
	req, _ := dnsRequest("cdn.voice.example.org")
	appliedBeforeReply := false
	response, err := dnsQuestion(e.serve(req, func() error {
		nft := compileRoutesForTest(t).nft
		appliedBeforeReply = strings.Contains(nft, "203.0.113.7") && strings.Contains(nft, "udp dport 5000-5100") && strings.Contains(nft, "tcp dport 443")
		return nil
	}), true)
	if err != nil || len(response.Answers) != 1 || !appliedBeforeReply || queries != 1 {
		t.Fatalf("DNS not covered before reply, queries %d, err %v", queries, err)
	}
	now = now.Add(31 * time.Second)
	if strings.Contains(compileRoutesForTest(t).nft, "udp dport 5000-5100") {
		t.Fatal("expired DNS IP still used")
	}
	s.Addresses = []string{"192.0.2.0/24"}
	rt.Services["office"] = s
	gatewayConfig.values["dns.enabled"] = "false"
	nft := compileRoutesForTest(t).nft
	if !strings.Contains(nft, "192.0.2.0/24") || !strings.Contains(nft, "udp dport 5000-5100") {
		t.Fatal("missing static route")
	}
	rt.Profiles[0].Rules[0].Disabled = true
	e.watchServices(rt)
	if e.watchedLocked("cdn.voice.example.org") {
		t.Fatal("disabled route still watching domains")
	}
}

func TestRouteServiceTransaction(t *testing.T) {
	sys := transactionSetup(t)
	old := routingDNS
	t.Cleanup(func() { routingDNS = old })
	routingDNS = newDNSEngine(nil)
	rt = serviceTestModel(routeService{Name: "Office", Domains: []string{"old.test"}, Addresses: []string{"192.0.2.4"}})
	rt.Overrides[wgMod.Clients()[0].IP] = []Rule{{ID: "personal", Exit: "block", Match: "service:office"}}
	if err := saveJSON("routes.json", rt); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(rt)
	var next Routes
	if err := json.Unmarshal(data, &next); err != nil {
		t.Fatal(err)
	}
	next.Services["office"] = routeService{Name: "Office", Domains: []string{"new.test"}, Addresses: []string{"192.0.2.5"}}
	if strings.Count(compileRouteModel(routeRegistry{active: legacyRouteResources()}, next, wgMod.Clients()).nft, "192.0.2.5") < 2 {
		t.Fatal("client and profile did not follow one definition")
	}
	sys.fail = "ip rule add fwmark 0x11 lookup 101 priority 1101"
	if err := setRoutes(next); err == nil {
		t.Fatal("expected failure")
	}
	if !routingDNS.watchedLocked("old.test") || routingDNS.watchedLocked("new.test") || rt.Services["office"].Addresses[0] != "192.0.2.4" {
		t.Fatal("service rollback failed")
	}
}
