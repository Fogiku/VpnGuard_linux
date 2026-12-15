package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDPICorrectFallback(t *testing.T) {
	k, h, now := learningFixture(t)
	old := dpiRoutes.hints
	dpiRoutes.hints = nil
	t.Cleanup(func() { dpiRoutes.hints = old })
	s := rt.Services["office"]
	s.CorrectFallback = true
	rt.Services["office"] = s
	if err := validateServices(rt.Services); err != nil {
		t.Fatal(err)
	}
	reply, id := true, uint32(101)
	row := flowRow{Source: k.source, Destination: k.destination, Protocol: k.protocol, DestinationPort: k.port, SourcePort: 38001, ConntrackID: &id, Mark: 0x00140000, SeenReply: &reply}
	events := &flowEventSession{last: now, frame: flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano(), Rows: []flowLifetime{{Row: row, Generation: "one"}}}}
	view := &flowModule{at: now, events: events, rows: []flowRow{row}, bindings: map[string]dpiBinding{}}
	bind := func(label string) {
		observed := row
		observed.Application = label
		observed.ConntrackID = nil // nDPI does not supply the kernel ID.
		view.bindings["one"] = dpiBinding{Epoch: "boot", Generation: "one", Observation: dpiObservation{Flow: observed, Source: wgMod.iface(), First: now, Last: now}}
	}
	bind(h.label)
	view.publishDPIRouteHints()
	plan := compileRoutesForTest(t)
	request := func(at time.Time) policyFlowRequest {
		var req policyFlowRequest
		req.addDPICorrections(plan, rt, nil, map[string]string{k.source: h.owner}, view, at)
		return req
	}
	identity := fmt.Sprintf("tcp/%s/38001/%s/443/0/101", k.source, k.destination)
	req := request(now)
	c, ok := req.DPIFlows[identity]
	if !ok || len(req.DPIFlows) != 1 || !c.Services["office"] || c.Until != h.expires.Unix() || !req.FallbackRules["p1_all"] || req.FallbackRules["p1_call"] || req.CorrectionRules["p1_call"] != "office" {
		t.Fatalf("missing fallback correction: %+v", req)
	}
	match := strings.Index(plan.nft, "ct state new ip saddr "+k.source+" ip daddr "+k.destination+" tcp dport 443")
	if match < 0 || match > strings.Index(plan.nft, `comment "p1_all"`) {
		t.Fatal("missing application rule ahead of fallback")
	}
	if len(request(h.expires).DPIFlows) != 0 {
		t.Fatal("expired evidence")
	}
	view.truncated = true
	if len(request(now).DPIFlows) != 0 {
		t.Fatal("incomplete snapshot")
	}
	view.truncated = false
	bind("TLS")
	if len(request(now).DPIFlows) != 0 {
		t.Fatal("generic observation")
	}
	bind(h.label)
	reply = false
	if len(request(now).DPIFlows) != 0 {
		t.Fatal("unanswered connection")
	}
	reply = true
	s.CorrectFallback = false
	rt.Services["office"] = s
	if len(request(now).DPIFlows) != 0 || strings.Contains(compileRoutesForTest(t).nft, k.destination) {
		t.Fatal("single observation remained active after opt-out")
	}
	s.CorrectFallback = true
	rt.Services["office"] = s
	bind("TLS.YouTube")
	view.publishDPIRouteHints()
	if len(learnedServices.live) != 0 || strings.Contains(compileRoutesForTest(t).nft, k.destination) {
		t.Fatal("conflicting label retained")
	}
}

func TestDPICorrectionRequiresLiveObservation(t *testing.T) {
	k, h, now := learningFixture(t)
	s := rt.Services["office"]
	s.CorrectFallback = true
	rt.Services["office"] = s
	hints := map[dpiRouteKey]dpiRouteHint{k: h}
	var l serviceLearning
	l.update(rt, nil, serviceTestSamples(k, h, now)[:1], hints, now)
	l.update(rt, nil, nil, hints, now.Add(time.Second))
	if len(l.live) != 1 {
		t.Fatal("lost direct evidence before expiry")
	}
	var restored serviceLearning
	restored.update(rt, nil, nil, hints, now.Add(time.Second))
	if len(restored.live) != 0 {
		t.Fatal("reconstructed live match from disk")
	}
	s.LearnDPI = ""
	rt.Services["office"] = s
	if validateServices(rt.Services) == nil {
		t.Fatal("accepted correction without label")
	}
}
