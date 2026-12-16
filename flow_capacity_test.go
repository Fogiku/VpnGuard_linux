package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func flowLoad(n int) (*flowModule, []dpiObservation, dpiCapture) {
	now := time.Now()
	capture := dpiCapture{Source: "lan0", Version: "4.2.0", GuessDisabled: true, Start: now.Add(-2 * time.Second), End: now.Add(-time.Second)}
	frame := flowEventFrame{Epoch: "0123456789abcdef0123456789abcdef", DrainedAtNs: now.UnixNano()}
	m := &flowModule{at: now, sampleInterface: capture.Source, bindings: map[string]dpiBinding{}}
	var observations []dpiObservation
	for i := range n {
		id := uint32(i + 1)
		r := flowRow{Protocol: "tcp", Source: "192.0.2.1", Destination: "198.51.100.1", SourcePort: 10000 + i, DestinationPort: 443, ConntrackID: &id}
		m.rows = append(m.rows, r)
		gen := frame.Epoch + ":" + strconv.Itoa(i+1)
		frame.Rows = append(frame.Rows, flowLifetime{Generation: gen, ObservedNewAt: float64(now.Unix() - 5), Row: r})
		if i%8 == 0 {
			d := dpiObservation{Flow: r, Source: capture.Source, First: capture.Start, Last: capture.End}
			d.Flow.Application = "TLS"
			observations = append(observations, d)
			m.bindings[gen] = dpiBinding{Epoch: frame.Epoch, Generation: gen, Observation: d}
		}
	}
	m.events = &flowEventSession{frame: frame, last: now}
	return m, observations, capture
}

func BenchmarkFlowCapacity(b *testing.B) {
	setup(b)
	b.Run("page", func(b *testing.B) {
		m, _, _ := flowLoad(1024)
		b.ResetTimer()
		for b.Loop() {
			if len(m.pageTables(960, 64, "")[0].Rows) != 64 {
				b.Fatal("last page missing")
			}
		}
	})
	b.Run("bind", func(b *testing.B) {
		m, observed, c := flowLoad(1024)
		before := dpiBoundary{Frame: m.events.frame, At: c.Start}
		after := dpiBoundary{Frame: m.events.frame, At: c.End}
		b.ResetTimer()
		for b.Loop() {
			bindings := bindDPIBatch(observed, c, before, after)
			if len(bindings) != 128 {
				b.Fatal("incomplete bindings")
			}
		}
	})
}

func TestFlowCapacityAndLastPage(t *testing.T) {
	setup(t)
	// A large snapshot can outlive the WAN cache. This fixture implements only the collector.
	gatewayConfig.values["net.wan"] = "eth0"
	oldS, oldSim := S, Sim
	t.Cleanup(func() { S, Sim = oldS, oldSim })
	sys := &flowTestSys{Sys: S}
	S, Sim = sys, false
	if !strings.Contains(flowSnapshotScript, "FLOW_LIMIT = "+strconv.Itoa(maxFlowRows)+"\n") {
		t.Fatal("collector and Go budgets differ")
	}
	fixture, _, _ := flowLoad(1025)
	m := &flowModule{}
	for _, tc := range []struct {
		n         int
		truncated bool
		level     int
	}{{513, false, 0}, {1024, false, 0}, {1024, true, 1}, {1025, false, 1}} {
		buf, err := json.Marshal(map[string]any{"rows": fixture.rows[:tc.n], "truncated": tc.truncated})
		if err != nil {
			t.Fatal(err)
		}
		sys.output = string(buf)
		if err := m.Set("flows.enabled", "true"); err != nil {
			t.Fatal(err)
		}
		counts := m.snapshotCounts()
		if m.Status().Level != tc.level {
			t.Fatal(tc, m.Status())
		}
		if tc.n > 1024 {
			if counts != nil {
				t.Fatal("accepted oversized frame")
			}
			continue
		}
		if counts == nil || counts.Truncated != tc.truncated || counts.TCP != tc.n {
			t.Fatal(tc, counts)
		}
		if tc.n == 1024 {
			page := m.pageTables(960, 64, "192.0.2.1")[0]
			if page.Page.Total != 1024 || len(page.Rows) != 64 || page.Rows[63][0] != "1023" {
				t.Fatal("last page")
			}
		}
		if tc.truncated && !strings.Contains(m.Status().Why, "1024") {
			t.Fatal(m.Status().Why)
		}
	}
}

func TestFlowEventCapacity(t *testing.T) {
	fixture, _, _ := flowLoad(1025)
	for _, n := range []int{1024, 1025} {
		frame := fixture.events.frame
		frame.Rows = frame.Rows[:n]
		buf, err := json.Marshal(frame)
		if err != nil || len(buf) > 1<<20 {
			t.Fatal(err, len(buf))
		}
		session := startFlowEvents(eventTestRunner{line: string(buf)})
		defer session.stop()
		if n == 1024 {
			waitEventReady(t, session)
			if session.summary().Active != 1024 {
				t.Fatal("lost lifetime")
			}
		} else {
			select {
			case <-session.done:
				if session.summary() != nil {
					t.Fatal("retained oversized heartbeat")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("accepted oversized heartbeat")
			}
		}
	}
}

func TestFlowBatchIsolation(t *testing.T) {
	m, observed, c := flowLoad(1024)
	a := dpiBoundary{Frame: m.events.frame, At: c.Start}
	b := dpiBoundary{Frame: m.events.frame, At: c.End}
	// Multiple zones for a tuple remove only that candidate.
	duplicate := a.Frame.Rows[0]
	duplicate.Row.Zone = 2
	a.Frame.Rows = append(a.Frame.Rows[:len(a.Frame.Rows):len(a.Frame.Rows)], duplicate)
	bound := bindDPIBatch(observed, c, a, b)
	if _, ok := bound[duplicate.Generation]; ok || len(bound) != 127 {
		t.Fatal("ambiguous candidate or lost unrelated bindings", len(bound))
	}
	m.truncated = true
	if len(m.snapshotLabels()) > 0 {
		t.Fatal("trusted truncated snapshot")
	}
}
