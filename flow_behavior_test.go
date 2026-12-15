package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"vpnguard/internal/flowml"
)

func TestBehaviorConnectionSequence(t *testing.T) {
	row := func(gen, src, proto string, at float64) flowLifetime {
		return flowLifetime{Generation: gen, ObservedNewAt: at, Row: flowRow{Source: src, Protocol: proto}}
	}
	rows := []flowLifetime{row("last", "a", "tcp", 10), row("prev", "a", "tcp", 9.75), row("other", "b", "tcp", 9.99), row("old", "a", "udp", 4), row("same", "a", "udp", 10)}
	ctx := connectionContexts(rows)
	if ctx["last"].PreviousMS != 250 || !ctx["last"].SameTransport || ctx["last"].Burst != 1 || ctx["same"].SameTransport || ctx["other"].Burst != 0 || ctx["old"].PreviousMS != 10000 {
		t.Fatal(ctx)
	}
}

func TestBehaviorDisplayOnlyAndRestart(t *testing.T) {
	setup(t)
	oldDNS := routingDNS
	routingDNS = nil
	t.Cleanup(func() { routingDNS = oldDNS })
	for _, k := range []string{"flows.enabled", "flows.dpiEnabled", "flows.eventsEnabled", behaviorKey} {
		gatewayConfig.values[k] = "true"
	}
	peer := wgMod.Clients()[0]
	now := time.Now()
	m := &flowModule{at: now, events: &flowEventSession{last: now, frame: flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano()}}, bindings: map[string]dpiBinding{}}
	reply := true
	add := func(i int, label string, length int32) {
		id := uint32(100 + i)
		g := fmt.Sprintf("gen-%d", i)
		r := flowRow{ConntrackID: &id, Source: peer.IP, SourcePort: 30001 + i, Destination: fmt.Sprintf("203.0.113.%d", i+1), DestinationPort: 443, Protocol: "tcp", SeenReply: &reply}
		m.rows = append(m.rows, r)
		m.events.frame.Rows = append(m.events.frame.Rows, flowLifetime{Row: r, Generation: g})
		r.Application = label
		f := &flowml.Features{Trace: flowml.Trace{Sizes: [8]int32{120, -length, 160, -length, 120, -length, 140, -length}}}
		m.bindings[g] = dpiBinding{Epoch: "boot", Generation: g, Observation: dpiObservation{Flow: r, Source: wgMod.iface(), First: now, Last: now, features: f}}
	}
	for i := range 3 {
		add(i, "TLS.YouTube", 1350+int32(i))
		add(3+i, "Discord", 120+int32(i))
	}
	add(6, "Unknown", 1355)
	before := routeRevision(rt)
	m.updateBehavior(now)
	m.updateBehavior(now)
	if len(m.learner.model) != 6 || len(m.behavior.predictions) != 1 {
		t.Fatalf("training size %d, predictions %v", len(m.learner.model), m.behavior.predictions)
	}
	row := m.Tables()[0].Rows[6]
	if row[5] != "Unknown" || row[11] != "YouTube" || !strings.Contains(row[12], "Предположительно · ML") || routeRevision(rt) != before {
		t.Fatal(row)
	}
	raw, err := os.ReadFile(filepath.Join(DataDir, behaviorFile))
	if err != nil || strings.Contains(string(raw), peer.IP) || strings.Contains(string(raw), peer.Pub) || strings.Contains(string(raw), "203.0.113.") || strings.Contains(string(raw), "gen-") {
		t.Fatal("unexpected identifiers in storage", err)
	}
	m.learner = behaviorLearner{}
	m.rows = m.rows[6:]
	m.updateBehavior(now)
	if len(m.learner.model) != 6 || len(m.behavior.predictions) != 1 {
		t.Fatal("history did not survive reload")
	}
	m.truncated = true
	m.updateBehavior(now)
	if len(m.behavior.predictions) > 0 {
		t.Fatal("partial snapshot")
	}
	m.truncated = false
	reply = false
	m.updateBehavior(now)
	if len(m.behavior.predictions) > 0 {
		t.Fatal("unanswered flow")
	}
	reply = true
	rt.Profiles = append(rt.Profiles, Profile{ID: "second"})
	rt.Clients[peer.IP] = "second"
	m.updateBehavior(now)
	if len(m.behavior.predictions) > 0 {
		t.Fatal("profile leak")
	}
	if _, err := m.Do("clear-behavior", nil); err != nil {
		t.Fatal(err)
	}
	var reset behaviorLearner
	reset.load(now.Unix())
	if len(reset.model) != 0 || m.behavior != nil {
		t.Fatal("stale examples")
	}
}

type mlWorkerFixture struct {
	Sys
	result string
}

func (s mlWorkerFixture) Run(_ time.Duration, input, name string, args ...string) (string, int) {
	if name == "python3" && input == passiveDPIScript && strings.Join(args, " ") == "- --behavior "+wgMod.iface() {
		return s.result, 0
	}
	return "", 1
}

func TestBehaviorCaptureBinding(t *testing.T) {
	setup(t)
	origSys, origSim := S, Sim
	t.Cleanup(func() { S, Sim = origSys, origSim })
	Sim = false
	for _, key := range []string{"flows.enabled", "flows.dpiEnabled", "flows.eventsEnabled", behaviorKey} {
		gatewayConfig.values[key] = "true"
	}
	now := time.Now().Truncate(time.Millisecond)
	id := uint32(1)
	row := flowRow{Source: "192.0.2.10", Destination: "198.51.100.20", SourcePort: 41001, DestinationPort: 80, Protocol: "tcp", ConntrackID: &id}
	frame := flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano(), Rows: []flowLifetime{{Row: row, Generation: "one", ObservedNewAt: float64(now.Unix() - 1)}}}
	events := &flowEventSession{last: now, frame: frame}
	stamp := fmt.Sprintf("%d.%03d", now.Unix(), now.Nanosecond()/1e6)
	csv := fmt.Sprintf("%s0,6,%s,%s,192.0.2.10,41001,198.51.100.20,80,7.124,HTTP.YouTube\n", dpiCSVHeader, stamp, stamp)
	for _, tc := range []struct {
		payload string
		ok      bool
	}{
		{`[{"sizes":[109,-185,109,-185,109,-185,109,-185],"gaps":[0,0,0,0,0,0,0]}]`, true},
		{`[null]`, false},
		{`[{"sizes":[109,-185],"gaps":[0]}]`, false},
		{`[{"sizes":[109,-185,109,-185,109,-185,109,-185],"gaps":[0,0,0,0,0,0,-1]}]`, false},
	} {
		S = mlWorkerFixture{origSys, fmt.Sprintf(`{"start":%d,"end":%d,"packets":8,"csv":%q,"traces":%s}`, now.UnixMilli(), now.UnixMilli(), csv, tc.payload)}
		_, summary, bindings := sampleDPITable(wgMod.iface(), events)
		d := bindings["one"].Observation
		if summary.Status != "sample" || d.Flow.Application != "HTTP.YouTube" || (d.features != nil) != tc.ok {
			t.Fatal(summary, d)
		}
	}
}
