package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"vpnguard/internal/flowml"
)

func behaviorSample(id, label string, at time.Time, size int32) behaviorInput {
	e := flowml.Example{Generation: serviceHash(id), Scope: serviceHash("client"), Label: label, At: at.Unix()}
	if size != 0 {
		e.Features.Sizes = [8]int32{100, -size, 100, -size, 100, -size, 100, -size}
	}
	return behaviorInput{generation: id, example: e, at: at, key: dpiRowKey{ID: 1}}
}

func runBehaviorBatch(l *behaviorLearner, now time.Time, batch ...behaviorInput) (behaviorStats, behaviorView) {
	v := behaviorView{previous: map[string]string{}, predictions: map[string]string{}}
	stats := l.processBatch(batch, now, &v)
	return stats, v
}

func TestBehaviorDelayedEvidence(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, labelFirst := range []bool{false, true} {
		var l behaviorLearner
		trace := behaviorSample("a", "", now, 1200)
		label := behaviorSample("a", "Discord", now, 0)
		first, second := trace, label
		if labelFirst {
			first, second = second, first
		}
		second.at = now.Add(30 * time.Second)
		second.example.At = second.at.Unix()
		s, _ := runBehaviorBatch(&l, now, first)
		if s.added != 0 || len(l.model) != 0 {
			t.Fatal("partial example")
		}
		s, v := runBehaviorBatch(&l, second.at, second)
		if s.joined != 1 || s.added != 1 || l.model[0].Label != "Discord" || l.model[0].Features != trace.example.Features || (v.previous["a"] == "Discord") != labelFirst {
			t.Fatal(s, v, l.model)
		}
		s, _ = runBehaviorBatch(&l, second.at, second)
		if s.added != 0 || len(l.model) != 1 {
			t.Fatal("duplicate vote")
		}
	}
}

func TestBehaviorEvidenceBoundaries(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, change := range map[string]func(*behaviorInput){
		"generation": func(b *behaviorInput) { b.example.Generation = serviceHash("new") },
		"scope":      func(b *behaviorInput) { b.example.Scope = serviceHash("other") },
		"tuple":      func(b *behaviorInput) { b.key.SourcePort++ },
		"conntrack":  func(b *behaviorInput) { b.key.ID++ },
		"ttl":        func(b *behaviorInput) { b.at = now.Add(dpiRouteTTL) },
		"clock":      func(b *behaviorInput) { b.at = now.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			var l behaviorLearner
			runBehaviorBatch(&l, now, behaviorSample("a", "YouTube", now, 0))
			later := now.Add(20 * time.Second)
			_, v := runBehaviorBatch(&l, later, behaviorSample("a", "", later, 0))
			if v.previous["a"] != "YouTube" {
				t.Fatal("missing short-flow label")
			}
			b := behaviorSample("a", "", later, 1200)
			change(&b)
			s, v := runBehaviorBatch(&l, b.at, b)
			if s.added != 0 || len(v.previous) != 0 || len(l.model) != 0 {
				t.Fatal(s, v)
			}
		})
	}
}

func TestBehaviorConflictAndReset(t *testing.T) {
	setup(t)
	now := time.Now()
	m := &flowModule{}
	l := &m.learner
	l.load(now.Unix())
	runBehaviorBatch(l, now, behaviorSample("a", "Discord", now, 1200))
	if err := l.save(now.Unix()); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Second)
	s, _ := runBehaviorBatch(l, later, behaviorSample("a", "YouTube", later, 0))
	if s.conflicts != 1 || len(l.model) != 0 {
		t.Fatal(s, l.model)
	}
	if err := l.save(later.Unix()); err != nil {
		t.Fatal(err)
	}
	var restored behaviorLearner
	restored.load(later.Unix())
	if len(restored.model) != 0 {
		t.Fatal("conflicting vote survived restart")
	}
	s, v := runBehaviorBatch(l, later, behaviorSample("a", "", later, 1200))
	if s.conflicts != 1 || len(v.previous) != 0 || s.added != 0 {
		t.Fatal(s, v)
	}
	if _, err := m.clearBehavior(); err != nil || len(l.recent) != 0 {
		t.Fatal(err, l.recent)
	}
}

func TestBehaviorBatchEvaluation(t *testing.T) {
	var l behaviorLearner
	now := time.Unix(1000, 0)
	var batch []behaviorInput
	for i := range 4 {
		batch = append(batch, behaviorSample(fmt.Sprint("a", i), "YouTube", now, 1400), behaviorSample(fmt.Sprint("b", i), "Discord", now, 150))
	}
	s, _ := runBehaviorBatch(&l, now, batch...)
	if s.added != 8 || l.checked != 0 {
		t.Fatal("same batch leaked into evaluation", s, l.checked)
	}
	runBehaviorBatch(&l, now, behaviorSample("new", "YouTube", now, 1400))
	if l.checked != 1 || l.matched != 1 {
		t.Fatal(l.checked, l.matched)
	}
}

func TestBehaviorPreviousLabelDisplay(t *testing.T) {
	setup(t)
	for _, k := range []string{"flows.enabled", "flows.dpiEnabled", "flows.eventsEnabled", behaviorKey} {
		gatewayConfig.values[k] = "true"
	}
	now := time.Now()
	id, reply := uint32(11), true
	r := flowRow{Source: wgMod.Clients()[0].IP, Destination: "203.0.113.28", Protocol: "tcp", SourcePort: 30001, DestinationPort: 443, ConntrackID: &id, SeenReply: &reply}
	events := &flowEventSession{last: now, frame: flowEventFrame{Epoch: "boot", DrainedAtNs: now.UnixNano(), Rows: []flowLifetime{{Row: r, Generation: "one"}}}}
	m := &flowModule{at: now, events: events, rows: []flowRow{r}, bindings: map[string]dpiBinding{}}
	observe := func(app string, at time.Time) {
		r.Application = app
		m.bindings["one"] = dpiBinding{Epoch: "boot", Generation: "one", Observation: dpiObservation{Flow: r, Source: wgMod.iface(), First: at, Last: at}}
		m.updateBehavior(at)
	}
	observe("TLS.YouTube", now.Add(-time.Second))
	observe("TLS", now)
	row := m.Tables()[0].Rows[0]
	if row[5] != "TLS" || row[11] != "YouTube" || !strings.Contains(row[12], "предыдущая метка") || len(m.learner.model) != 0 {
		t.Fatal(row)
	}
	gatewayConfig.values[behaviorKey] = "false"
	m.updateBehavior(now)
	if len(m.learner.recent) != 0 {
		t.Fatal("retained evidence after disable")
	}
}
