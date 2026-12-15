package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func updateDPIRouteHints(rows []flowRow, labels map[dpiRowKey]dpiObservation, owners map[string]string, usable bool, now time.Time) bool {
	return updateVerifiedHints(verifiedDPISamples(rows, labels, owners, now), usable, now)
}

func serviceTestSamples(key dpiRouteKey, h dpiRouteHint, now time.Time) []dpiSample {
	return []dpiSample{
		{key, h, dpiObservation{generation: "s/2", First: now, Last: now}},
		{key, h, dpiObservation{generation: "s/1", First: now.Add(-time.Second), Last: now.Add(-time.Second)}},
	}
}

func learningFixture(t *testing.T) (dpiRouteKey, dpiRouteHint, time.Time) {
	t.Helper()
	setup(t)
	for _, name := range []string{"flows.enabled", "flows.dpiEnabled", "flows.eventsEnabled", "net.pinFlows"} {
		gatewayConfig.values[name] = "true"
	}
	old := routingDNS
	t.Cleanup(func() { routingDNS = old })
	routingDNS = newDNSEngine(nil)
	rt = serviceTestModel(routeService{Name: "Voice", LearnDPI: "Discord", Domains: []string{"voice.invalid"}, Ports: []string{"tcp:441-445"}})
	routingDNS.watchServices(rt)
	peer := wgMod.Clients()[0]
	now := time.Now().Truncate(time.Second)
	return dpiRouteKey{peer.IP, "203.0.113.8", "tcp", 443}, dpiRouteHint{"tls.discord", peer.Pub, now.Add(dpiRouteTTL), false}, now
}

func TestServiceLearningEvidenceAndRestart(t *testing.T) {
	k, h, now := learningFixture(t)
	observations := serviceTestSamples(k, h, now)
	hints := map[dpiRouteKey]dpiRouteHint{k: h}
	owners := map[string]string{k.source: h.owner}
	before := routeRevision(rt)
	learnedServices.update(rt, nil, observations[:1], hints, now)
	learnedServices.update(rt, nil, observations[:1], hints, now)
	if len(learnedServices.live) != 0 {
		t.Fatal("same generation counted twice")
	}
	path := filepath.Join(DataDir, serviceLearningFile)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), h.owner) || strings.Contains(string(data), "s/2") {
		t.Fatal("raw identity persisted")
	}
	var restarted serviceLearning
	restarted.load(now)
	if len(restarted.rows) != 1 || len(restarted.live) != 0 {
		t.Fatal("cold load must restore only history")
	}
	observations[0].observation.generation = "s/3"
	if !restarted.update(rt, nil, observations[:1], hints, now) {
		t.Fatal("new generation did not corroborate saved evidence")
	}
	if len(restarted.matches("office", rt, nil, owners, now)) != 1 || len(restarted.matches("office", rt, nil, owners, h.expires)) != 0 {
		t.Fatal("missing or stale condition")
	}
	if len(restarted.matches("office", rt, nil, map[string]string{k.source: "other"}, now)) != 0 {
		t.Fatal("changed owner")
	}
	learnedServices.update(rt, nil, observations[:1], hints, now)
	nft := compileRoutesForTest(t).nft
	if !strings.Contains(nft, "ct state new ip saddr "+k.source+" ip daddr "+k.destination+" tcp dport 443 meta time <") || !strings.Contains(nft, "p1_call") || routeRevision(rt) != before {
		t.Fatal("missing exact rule or mutated static service")
	}
	rt.Profiles = append(rt.Profiles, Profile{ID: "p2", Rules: rt.Profiles[0].Rules})
	rt.Clients[k.source] = "p2"
	if len(restarted.matches("office", rt, nil, owners, now)) != 0 {
		t.Fatal("changed profile")
	}
	delete(rt.Clients, k.source)
	s := rt.Services["office"]
	s.LearnDPI = ""
	rt.Services["office"] = s
	if hasServiceLearning(rt) || strings.Contains(compileRoutesForTest(t).nft, k.destination) {
		t.Fatal("disabled service still used")
	}
	if err := restarted.forget("office"); err != nil {
		t.Fatal(err)
	}
	var clear serviceLearning
	clear.load(now)
	if len(clear.rows) != 0 || len(restarted.live) != 0 {
		t.Fatal("history not cleared")
	}
}

func TestServiceLearningDNSAndConflicts(t *testing.T) {
	k, h, now := learningFixture(t)
	e := routingDNS
	e.now = func() time.Time { return now.Add(-2 * time.Second) }
	send := func(client, host, ip string) {
		q, _ := dnsRequest(host)
		e.sentDNS("WG", client, false, dnsTestResponse(q, dnsTestA(host, ip, 90)))
	}
	send(k.source, "edge.new.example", k.destination)
	send("10.253.0.99", "other.example", k.destination)
	k2 := k
	k2.destination = "203.0.113.9"
	send(k.source, "edge.new.example", k2.destination)
	hints := map[dpiRouteKey]dpiRouteHint{k: h, k2: h}
	samples := serviceTestSamples(k, h, now)
	samples[1].key = k2
	samples[1].observation.Last = now
	var l serviceLearning
	l.update(rt, nil, samples, hints, now)
	if len(l.live) != 2 || len(l.rows) != 2 {
		t.Fatalf("fresh domain corroboration: %+v", l.rows)
	}
	raw, _ := json.Marshal(l.report("office", rt.Services["office"], now))
	if !strings.Contains(string(raw), "edge.new.example") || strings.Contains(string(raw), "other.example") || strings.Contains(string(raw), "generation") {
		t.Fatal(string(raw))
	}
	send(k.source, "another.example", k.destination)
	l.update(rt, nil, nil, hints, now)
	if len(l.live) != 0 {
		t.Fatal("shared address or uncorroborated domain used")
	}
	h.ambiguous = true
	l.update(rt, nil, nil, map[dpiRouteKey]dpiRouteHint{k2: h}, now)
	if len(l.rows) != 0 {
		t.Fatal("label conflict retained")
	}
}

func TestServiceLearningAdmissionAndExpiry(t *testing.T) {
	k, h, now := learningFixture(t)
	for _, label := range []string{"Unknown", "TLS", "Google", "Discord.X", "TLS.Discord.extra"} {
		if dpiServiceName(label) != "" {
			t.Fatal(label)
		}
	}
	for label, want := range map[string]string{"QUIC.YouTubeUpload": "YouTube", "TLS.NetFlix": "Netflix", "SignalVoip": "Signal", "WhatsAppFiles": "WhatsApp", "WhatsAppCall": "WhatsApp", "Github": "GitHub"} {
		if dpiServiceName(label) != want {
			t.Fatal(label)
		}
	}
	if validateServices(map[string]routeService{"abc": {Name: "Bad", Domains: []string{"x.test"}, LearnDPI: "TLS"}}) == nil {
		t.Fatal("accepted generic label")
	}
	var l serviceLearning
	try := func(key dpiRouteKey, h dpiRouteHint) {
		l.update(rt, nil, serviceTestSamples(key, h, now), map[dpiRouteKey]dpiRouteHint{key: h}, now)
		if len(l.rows) != 0 || len(l.live) != 0 {
			t.Fatal(key, h)
		}
	}
	wrong := k
	wrong.port = 446
	try(wrong, h)
	wrong = k
	wrong.protocol = "udp"
	try(wrong, h)
	wrong = k
	wrong.destination = "192.168.10.1"
	try(wrong, h)
	other := h
	other.label = "quic.youtube"
	try(k, other)
	rt.Profiles[0].Rules[0].Disabled = true
	try(k, h)
	rt.Overrides = map[string][]Rule{"10.253.0.99": {{Match: "service:office"}}}
	try(k, h)
	rt.Overrides[k.source] = []Rule{{Match: "service:office"}}
	l.update(rt, nil, serviceTestSamples(k, h, now), map[dpiRouteKey]dpiRouteHint{k: h}, now)
	if len(l.live) != 1 {
		t.Fatal("personal rule")
	}
	l.update(rt, nil, nil, nil, now)
	if len(l.live) != 0 || len(l.rows) != 1 {
		t.Fatal("loss of continuity")
	}
	l.idle(now.Add(serviceRetention))
	if len(l.rows) != 0 {
		t.Fatal("retained expired history")
	}
}

func TestServiceLearningBoundFlowPipeline(t *testing.T) {
	k, h, now := learningFixture(t)
	old := dpiRoutes.hints
	dpiRoutes.hints = nil
	t.Cleanup(func() { dpiRoutes.hints = old })
	s := &flowEventSession{last: now, frame: flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano()}}
	m := &flowModule{at: now, events: s, bindings: map[string]dpiBinding{}}
	reply := true
	for i, gen := range []string{"gen1", "gen2"} {
		id := uint32(100 + i)
		row := flowRow{Source: k.source, Destination: k.destination, Protocol: k.protocol, DestinationPort: k.port, SourcePort: 35000 + i, SeenReply: &reply, ConntrackID: &id, Mark: 0x00140000}
		s.frame.Rows = append(s.frame.Rows, flowLifetime{Generation: gen, Row: row})
		m.rows = append(m.rows, row)
		row.Application = h.label
		m.bindings[gen] = dpiBinding{Epoch: "boot", Generation: gen, Observation: dpiObservation{Flow: row, Source: wgMod.iface(), First: now, Last: now}}
	}
	m.publishDPIRouteHints()
	if len(learnedServices.live) != 1 {
		t.Fatal("verified pair not admitted")
	}
	m.truncated = true
	m.publishDPIRouteHints()
	if len(learnedServices.live) != 0 {
		t.Fatal("truncated capture still applied")
	}
	m.truncated = false
	reply = false
	m.publishDPIRouteHints()
	if len(learnedServices.live) != 0 {
		t.Fatal("unanswered snapshot applied")
	}
	reply = true
	m.publishDPIRouteHints()
	for _, host := range []string{"first.example", "second.example"} {
		q, _ := dnsRequest(host)
		routingDNS.sentDNS("WG", k.source, false, dnsTestResponse(q, dnsTestA(host, k.destination, 60)))
	}
	if len(learnedServices.live) != 0 {
		t.Fatal("new DNS conflict did not withdraw match")
	}
}

func TestServiceLearningSuggestsNewIPWithoutSelfConfirmation(t *testing.T) {
	k, h, now := learningFixture(t)
	e := routingDNS
	e.now = func() time.Time { return now.Add(-2 * time.Second) }
	send := func(host, ip string) {
		q, _ := dnsRequest(host)
		e.sentDNS("WG", k.source, false, dnsTestResponse(q, dnsTestA(host, ip, 90)))
	}
	send("edge.unlisted.example", k.destination)
	learnedServices.update(rt, nil, serviceTestSamples(k, h, now), map[dpiRouteKey]dpiRouteHint{k: h}, now)
	newIP := "203.0.113.17"
	id, reply := uint32(100), true
	r := flowRow{Source: k.source, Destination: newIP, Protocol: k.protocol, DestinationPort: k.port, ConntrackID: &id, SeenReply: &reply}
	m := &flowModule{rows: []flowRow{r}, at: now}
	m.events = &flowEventSession{last: now, frame: flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano(), Rows: []flowLifetime{{Row: r, Generation: "boot:1"}}}}
	raw := r
	raw.Application = "Unknown"
	m.bindings = map[string]dpiBinding{"boot:1": {Epoch: "boot", Generation: "boot:1", Observation: dpiObservation{Flow: raw, Last: now, Source: wgMod.iface()}}}
	check := func(want string) {
		t.Helper()
		row := m.renderPage(0, 0, "")[0].Rows[0]
		if row[11] != want || want == "Discord" && (row[5] != "Unknown" || !strings.Contains(row[12], "Предположительно · история nDPI")) {
			t.Fatal(row)
		}
	}
	check("Unknown")
	send("edge.unlisted.example", newIP)
	check("Discord")
	if len(learnedServices.rows) != 1 || strings.Contains(compileRoutesForTest(t).nft, newIP) {
		t.Fatal("display guess entered policy")
	}
	m.rows[0].DestinationPort = 444
	check("Unknown")
	m.rows[0] = r
	m.truncated = true
	check("Unknown")
	m.truncated = false
	send("second.example", newIP)
	check("Unknown")
}
