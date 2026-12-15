package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"vpnguard/internal/flowml"
)

func TestBehaviorGroupAndManualReview(t *testing.T) {
	k, _, _ := learningFixture(t)
	gatewayConfig.values[behaviorKey] = "true"
	now := time.Now()
	m := &flowModule{at: now, events: &flowEventSession{last: now, frame: flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano()}}, bindings: map[string]dpiBinding{}}
	for i, app := range []string{"Discord", "TLS.Discord", "Unknown"} {
		gen := fmt.Sprint(i)
		id, reply := uint32(i+1), true
		row := flowRow{Source: k.source, Destination: k.destination, SourcePort: 30001 + i, DestinationPort: k.port, Protocol: "tcp", ConntrackID: &id, SeenReply: &reply}
		if i == 2 {
			row.Protocol = "udp"
		}
		m.rows = append(m.rows, row)
		m.events.frame.Rows = append(m.events.frame.Rows, flowLifetime{Generation: gen, Row: row, ObservedNewAt: float64(now.Unix() - 5 + int64(i))})
		row.Application = app
		f := behaviorSample(gen, app, now, 150).example.Features
		m.bindings[gen] = dpiBinding{Epoch: "boot", Generation: gen, Observation: dpiObservation{Flow: row, Source: wgMod.iface(), First: now, Last: now, features: &f}}
	}
	run := func() []string { m.updateBehavior(now); return m.pageTables(0, 64, "")[0].Rows[2] }
	if row := run(); row[11] != "Discord" || !strings.Contains(row[15], "Связанных потоков 2") || row[17] != "Discord" || len(m.learner.model) != 2 || len(m.behavior.strong) != 0 {
		t.Fatal(row)
	}
	m.events.frame.Rows[0].ObservedNewAt -= 5
	if row := run(); row[11] != "Unknown" {
		t.Fatal("unrelated connection", row)
	}
	m.events.frame.Rows[0].ObservedNewAt += 5
	b := m.bindings["2"]
	b.Observation.Flow.Application = "QUIC"
	b.Observation.annotateHandshake("www.youtube.com", false, nil)
	m.bindings["2"] = b
	if row := run(); row[14] != "Конфликт" || row[17] != "" || row[11] != "Unknown" {
		t.Fatal(row)
	}
	b.Observation.handshakeApp = ""
	m.bindings["2"] = b
	token := run()[16]
	if _, err := m.feedback(token, "confirm", "Steam"); err == nil {
		t.Fatal("confirmed arbitrary label")
	}
	if _, err := m.feedback(token, "confirm", "Discord"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.feedback(token, "exclude", ""); err == nil {
		t.Fatal("replayed review")
	}
	if len(m.learner.validation) != 0 || len(m.learner.model) != 3 {
		t.Fatal("invalid manual learning")
	}
	m.learner = behaviorLearner{}
	if row := run(); row[11] != "Discord" || row[14] != "Ручная" || len(m.learner.model) != 3 {
		t.Fatal(row)
	}
	if _, err := m.feedback(run()[16], "wrong", ""); err != nil {
		t.Fatal(err)
	}
	if row := run(); row[11] != "Unknown" || len(m.learner.model) != 2 {
		t.Fatal(row)
	}
	if _, err := m.feedback(run()[16], "assign", "Steam"); err != nil {
		t.Fatal(err)
	}
	if row := run(); row[11] != "Steam" || len(m.learner.model) != 3 {
		t.Fatal(row)
	}
	if _, err := m.feedback(run()[16], "exclude", ""); err != nil {
		t.Fatal(err)
	}
	token = run()[16]
	sample := m.learner.reviews[token]
	sample.expires = now.Add(-time.Second)
	m.learner.reviews[token] = sample
	if _, err := m.feedback(token, "assign", "Discord"); err == nil || len(m.learner.model) != 2 {
		t.Fatal("expired review")
	}
}

func TestBehaviorHandshakeAndRule(t *testing.T) {
	k, _, _ := learningFixture(t)
	o := dpiObservation{Flow: flowRow{Protocol: "udp", Application: "QUIC"}}
	o.annotateHandshake("CDN.DISCORD.COM.", true, nil)
	if o.handshakeApp != "Discord" || !strings.Contains(o.handshake, "HTTP/3") {
		t.Fatal(o)
	}
	for _, name := range []string{"127.0.0.1", "cdn.discord.com.evil.invalid", "bad!.discord.com"} {
		test := dpiObservation{Flow: o.Flow}
		test.annotateHandshake(name, true, nil)
		if test.handshakeApp != "" {
			t.Fatal(name)
		}
	}
	row := flowRow{Source: k.source, Destination: k.destination, Protocol: k.protocol, DestinationPort: k.port}
	if rule, _ := flowRecommendation(rt, nil, row, "Discord"); rule.ID != "call" {
		t.Fatal(rule)
	}
	row.Protocol = "udp"
	if rule, why := flowRecommendation(rt, nil, row, "Discord"); rule.ID != "" || !strings.Contains(why, "порт") {
		t.Fatal(rule, why)
	}
}

func TestBehaviorLegacyRestore(t *testing.T) {
	setup(t)
	now := time.Now()
	old := behaviorSample("old", "Discord", now, 150).example
	if err := saveJSON(behaviorFile, flowml.Model{old, old}); err != nil {
		t.Fatal(err)
	}
	var l behaviorLearner
	l.load(now.Unix())
	if len(l.model) != 1 || l.model[0] != old {
		t.Fatal(l.model)
	}
	l.load(now.Unix() + flowml.RetentionSeconds)
	if len(l.model) != 0 {
		t.Fatal("retained expired sample")
	}
}
