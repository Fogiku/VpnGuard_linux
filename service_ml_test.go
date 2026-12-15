package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMLValidationIsIndependentAndRevocable(t *testing.T) {
	now := time.Unix(1000, 0)
	var learner behaviorLearner
	var training []behaviorInput
	for i := range 5 {
		training = append(training, behaviorSample(fmt.Sprint("a", i), "Discord", now, 150), behaviorSample(fmt.Sprint("b", i), "YouTube", now, 1400))
	}
	runBehaviorBatch(&learner, now, training...)
	q := behaviorSample("unknown", "", now, 150)
	key := mlClass{q.example.Scope, "Discord"}
	_, v := runBehaviorBatch(&learner, now, q)
	if v.strong["unknown"] != key || v.validated[key] != 0 {
		t.Fatal("training batch validated itself", v)
	}
	for i := range 3 {
		b := behaviorSample(fmt.Sprint("v", i), "Discord", now, 150)
		runBehaviorBatch(&learner, now, b)
		_, v = runBehaviorBatch(&learner, now, b, q)
		if v.validated[key] != i+1 {
			t.Fatal("duplicate verification", v)
		}
	}
	if len(learner.model) != 13 {
		t.Fatal("prediction learned itself")
	}
	runBehaviorBatch(&learner, now, behaviorSample("error", "YouTube", now, 150))
	_, v = runBehaviorBatch(&learner, now, q)
	if v.validated[key] != 0 || len(v.strong) > 0 {
		t.Fatal("failed validation retained", v)
	}
}

func TestMLFallbackPipeline(t *testing.T) {
	k, _, _ := learningFixture(t)
	old := dpiRoutes.hints
	dpiRoutes.hints = nil
	t.Cleanup(func() { dpiRoutes.hints = old })
	gatewayConfig.values[behaviorKey] = "true"
	s := rt.Services["office"]
	s.RouteML = true
	s.CorrectFallback = true
	s.Ports = []string{"udp:443"}
	rt.Services["office"] = s
	rt.Profiles[0].Rules = []Rule{rt.Profiles[0].Rules[0], {ID: "deny", Match: "udp:444", Exit: "block"}, {ID: "all", Last: true, Exit: "meduza"}}
	k.protocol = "udp"
	orig := routeRevision(rt)
	now := time.Now()
	m := &flowModule{}
	start := func() {
		m.at = now
		m.rows = nil
		m.events = &flowEventSession{last: now, frame: flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano()}}
		m.bindings = map[string]dpiBinding{}
	}
	add := func(i int, app string, size int32, dst string) {
		gen := fmt.Sprint("gen", i)
		reply, id := true, uint32(i+1)
		row := flowRow{Source: k.source, Destination: dst, SourcePort: 30000 + i, DestinationPort: k.port, Protocol: k.protocol, SeenReply: &reply, ConntrackID: &id, Mark: 0x00140000}
		m.rows = append(m.rows, row)
		m.events.frame.Rows = append(m.events.frame.Rows, flowLifetime{Generation: gen, Row: row})
		row.Application = app
		f := behaviorSample(gen, app, now, size).example.Features
		m.bindings[gen] = dpiBinding{Epoch: "boot", Generation: gen, Observation: dpiObservation{Flow: row, Source: wgMod.iface(), First: now, Last: now, features: &f}}
	}
	tick := func() { m.updateBehavior(now); m.publishDPIRouteHints() }
	start()
	for i := range 5 {
		add(i, "Discord", 150, "203.0.113.40")
		add(i+5, "YouTube", 1400, "203.0.113.41")
	}
	tick()
	start()
	for i := range 3 {
		add(i+10, "Discord", 150, "203.0.113.40")
	}
	tick()
	match := "ct state new ip saddr " + k.source + " ip daddr " + k.destination + " udp dport 443"
	for i := range 3 {
		start()
		add(i+20, "Unknown", 150, k.destination)
		tick()
		tick()
		if got := strings.Contains(compileRoutesForTest(t).nft, match); got != (i == 2) {
			t.Fatalf("vote %d: match=%t, evidence=%+v, model=%+v", i+1, got, learnedServices.ml, m.behavior)
		}
	}
	if len(m.learner.model) != 13 || routeRevision(rt) != orig {
		t.Fatal("mutated static policy or training")
	}
	for e := range learnedServices.rows {
		if e.IP == k.destination {
			t.Fatal("ML entered nDPI history")
		}
	}
	plan := compileRoutesForTest(t)
	pos := strings.Index(plan.nft, match)
	if first, last := strings.Index(plan.nft, `comment "p1_deny"`), strings.Index(plan.nft, `comment "p1_all"`); first < 0 || first >= pos || last <= pos || !strings.Contains(plan.nft[pos:last], `comment "p1_call"`) {
		t.Fatal("ML priority or service tag")
	}
	owners := map[string]string{k.source: wgMod.Clients()[0].Pub}
	var req policyFlowRequest
	req.addDPICorrections(plan, rt, nil, owners, m, now)
	if len(req.DPIFlows) != 1 {
		t.Fatal("exact active UDP candidate missing", req.DPIFlows)
	}
	if len(learnedServices.mlMatches(rt, nil, owners, now.Add(dpiRouteTTL))) != 0 || len(learnedServices.mlMatches(rt, nil, map[string]string{k.source: "other"}, now)) != 0 {
		t.Fatal("expired or reassigned endpoint")
	}
	raw, _ := json.Marshal(learnedServices.report("office", s, now))
	if !strings.Contains(string(raw), `"count":3`) || strings.Contains(string(raw), "gen22") {
		t.Fatal(string(raw))
	}
	for _, change := range []func(*routeService){func(s *routeService) { s.RouteML = false }, func(s *routeService) { s.Ports = []string{"tcp:443"} }} {
		changed := s
		change(&changed)
		rt.Services["office"] = changed
		if strings.Contains(compileRoutesForTest(t).nft, match) {
			t.Fatal("disabled or wrong port admitted")
		}
	}
	rt.Services["office"] = s
	rt.Profiles[0].Rules[2].Exit = "block"
	if strings.Contains(compileRoutesForTest(t).nft, match) {
		t.Fatal("ML bypassed default deny")
	}
	rt.Profiles[0].Rules[2].Exit = "meduza"
	start()
	add(23, "TLS.YouTube", 1400, k.destination)
	tick()
	if strings.Contains(compileRoutesForTest(t).nft, match) {
		t.Fatal("explicit contradiction did not revoke ML")
	}
}

func TestMLGatesAndConflicts(t *testing.T) {
	k, h, now := learningFixture(t)
	gatewayConfig.values[behaviorKey] = "true"
	s := rt.Services["office"]
	s.RouteML = true
	rt.Services["office"] = s
	rt.Profiles[0].Rules[1].Exit = "direct"
	owners := map[string]string{k.source: h.owner}
	h.label = "unknown"
	h.ambiguous = true
	hints := map[dpiRouteKey]dpiRouteHint{k: h}
	class := mlClass{mlScope(rt, nil, k, h.owner), "Discord"}
	v := &behaviorView{validated: map[mlClass]int{class: 3}, predictions: map[string]string{}, strong: map[string]mlClass{}}
	var batch []dpiSample
	for i := range 3 {
		id := fmt.Sprint(i)
		v.strong[id] = class
		v.predictions[id] = class.label
		f := behaviorSample(id, "", now, 150).example.Features
		batch = append(batch, dpiSample{k, h, dpiObservation{generation: id, features: &f}})
	}
	var l serviceLearning
	l.load(now)
	update := func(b []dpiSample, usable bool) bool {
		l.updateML(rt, nil, owners, b, hints, v, usable, now)
		return len(l.mlMatches(rt, nil, owners, now)) == 1
	}
	v.validated[class] = 2
	if update(batch, true) {
		t.Fatal("insufficient validation")
	}
	v.validated[class] = 3
	if !update(batch, true) || update(nil, false) {
		t.Fatal("continuity")
	}
	if !update(batch, true) {
		t.Fatal("positive fixture")
	}
	v.validated[class] = 0
	if update(nil, true) {
		t.Fatal("failed quality not revoked")
	}
	v.validated[class] = 3
	batch[0].observation.handshakeApp = "YouTube"
	if update(batch, true) {
		t.Fatal("conflicting SNI permitted")
	}
	l.clearML()
	batch[0].observation.handshakeApp = ""
	v.context = map[string]flowContext{"0": {conflict: true}}
	if update(batch, true) {
		t.Fatal("conflicting group permitted")
	}
	l.clearML()
	v.context = nil
	v.predictions["other"] = "YouTube"
	other := batch[0]
	other.observation.generation = "other"
	if update(append([]dpiSample{other}, batch...), true) || update(batch, true) {
		t.Fatal("mixed guesses or cooldown")
	}
	l.clearML()
	if !update(batch, true) {
		t.Fatal("reset")
	}
	l.revokeShared(k.source, []string{k.destination})
	if len(l.ml) > 0 {
		t.Fatal("shared DNS retained")
	}
}
