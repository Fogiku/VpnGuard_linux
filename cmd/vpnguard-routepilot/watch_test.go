package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpnguard/adapters/ndpi42"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
)

func example(now int64, seq uint64) (envelope, string) {
	f := routing.Fence{Scope: "office", Base: 1, Generation: 1, Epoch: 1}
	m := routing.Member{Client: "one", Ingress: "lan"}
	all := netip.MustParsePrefix("::/0")
	dest := routing.Target{Action: routing.Route, Exit: "primary", Reserve: "backup"}
	rule := routing.Rule{ID: "video", Source: "manual", Class: "youtube", Priority: 1, Direction: "out", Protocol: "tcp", Src: all, Dst: all, Target: dest}
	flow := routing.Flow{Member: m, Class: "youtube", Direction: "out", Protocol: "tcp", Src: netip.MustParseAddr("2001:db8:1::10"), Dst: netip.MustParseAddr("2001:db8:2::20"), DstPort: 80}
	conn := routing.Connection{ID: "flow1", SrcPort: 41004, Flow: flow}
	r := request{
		Policy:   routing.Candidate{Fence: f, Members: []routing.Member{m}, Rules: []routing.Rule{rule}, Default: routing.Target{Action: routing.Block}},
		Active:   routing.ActivePolicy{Fence: f, From: now - 5, Until: now + 60, Up: map[string]bool{"primary": true, "backup": true}},
		Sequence: seq, Bindings: []routebridge.Binding{{Member: m, Source: flow.Src}},
		Samples:   []routing.Sample{{Serial: 10, Observation: routing.ConnectionObservation{Connection: conn, Actual: routing.Route, Exit: "primary", Seen: now, Until: now + 50}}},
		Witnesses: []routebridge.Witness{{Serial: 10, Connection: conn, StartedMS: now*1000 - 5000, ConfirmedMS: now * 1000}},
		Mapping:   []routebridge.Mapping{{ProtocolID: "7.124", Label: "HTTP.YouTube", Class: "youtube"}},
		Producer:  "test", Ingress: "lan", Capture: ndpi42.Capture{Producer: "test", Ingress: "lan", Version: "4.2.0", GuessDisabled: true, StartMS: now*1000 - 5000, EndMS: now * 1000},
		CaptureFence: f, CaptureSequence: seq,
	}
	csv := fmt.Sprintf("#flow_id,protocol,first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,ndpi_proto_num,ndpi_proto,server_name_sni\n0,6,%d.000,%d.000,2001:db8:1::10,41004,2001:db8:2::20,80,7.124,HTTP.YouTube,private.test\n", now-2, now-1)
	return envelope{Snapshot: r, CSVBytes: len(csv), CSVSHA256: sha256.Sum256([]byte(csv)), HealthSeen: now, Observed19: true}, csv
}

func record(t *testing.T, e envelope) []byte {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...)
}

func runStream(t *testing.T, meta []byte, csv string) ([]routebridge.ShadowReport, error) {
	t.Helper()
	var dst bytes.Buffer
	err := watch(t.Context(), io.NopCloser(bytes.NewReader(meta)), io.NopCloser(strings.NewReader(csv)), &dst)
	if strings.Contains(dst.String(), "2001:db8") || strings.Contains(dst.String(), "private.test") {
		t.Fatal("sensitive field")
	}
	var rows []routebridge.ShadowReport
	dec := json.NewDecoder(&dst)
	for {
		var r routebridge.ShadowReport
		if e := dec.Decode(&r); e == io.EOF {
			break
		} else if e != nil {
			t.Fatal(e)
		}
		rows = append(rows, r)
	}
	if len(rows) > 0 {
		last := rows[len(rows)-1]
		if !last.Shadow || !last.Reset || !last.DenyAll || len(last.Decisions) > 0 {
			t.Fatal("missing reset", last)
		}
		rows = rows[:len(rows)-1]
	}
	return rows, err
}

func TestStreamTunnelAndSerial(t *testing.T) {
	now := time.Now().Unix()
	a, csv := example(now, 1)
	b, _ := example(now, 2)
	delete(b.Snapshot.Active.Up, "primary")
	c, _ := example(now, 3)
	rows, err := runStream(t, bytes.Join([][]byte{record(t, a), record(t, b), record(t, c)}, nil), strings.Repeat(csv, 3))
	if err != nil || len(rows) != 3 || rows[0].DenyAll || rows[0].Next != now+10 || rows[0].Decisions[0].Against19 != "same" || rows[0].Decisions[0].Classification != routebridge.Confirmed {
		t.Fatal(rows, err)
	}
	d := rows[1].Decisions[0]
	if !rows[1].DenyAll || d.Change != routing.Reconnect || d.Target.Reason != routing.ReserveUsed || d.Target.Exit != "backup" || d.Against19 != "different" {
		t.Fatal("broken tunnel", d)
	}
	if !rows[2].DenyAll || rows[2].Decisions[0].Against19 != "unavailable" {
		t.Fatal("replayed retired serial", rows[2])
	}
}

func TestStreamComparison(t *testing.T) {
	for _, tc := range []struct {
		name     string
		edit     func(*request)
		expected string
		change   routing.Change
		reason   routing.Reason
	}{
		{"unconfirmed", func(r *request) { r.Witnesses = nil }, "pending", routing.Stop, routing.PendingClass},
		{"no-exit", func(r *request) { r.Active.Up = nil }, "different", routing.Stop, routing.NoExit},
		{"direct-to-vpn", func(r *request) { o := &r.Samples[0].Observation; o.Actual = routing.Direct; o.Exit = "" }, "different", routing.Reconnect, routing.RuleMatch},
		{"vpn-to-direct", func(r *request) { r.Policy.Rules[0].Target = routing.Target{Action: routing.Direct} }, "different", routing.Reconnect, routing.RuleMatch},
		{"direct", func(r *request) {
			o := &r.Samples[0].Observation
			o.Actual = routing.Direct
			o.Exit = ""
			r.Policy.Rules[0].Target = routing.Target{Action: routing.Direct}
		}, "same", routing.Keep, routing.RuleMatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, csv := example(time.Now().Unix(), 1)
			tc.edit(&e.Snapshot)
			rows, err := runStream(t, record(t, e), csv)
			if err != nil || len(rows) != 1 {
				t.Fatal(rows, err)
			}
			d := rows[0].Decisions[0]
			if d.Against19 != tc.expected || d.Change != tc.change || d.Target.Reason != tc.reason {
				t.Fatal(d)
			}
		})
	}
}

func TestStreamInvalidates(t *testing.T) {
	for name, edit := range map[string]func(*envelope){
		"stale":     func(e *envelope) { e.HealthSeen -= 10 },
		"rollback":  func(e *envelope) { e.HealthSeen-- },
		"future":    func(e *envelope) { e.HealthSeen += 60 },
		"wrong-csv": func(e *envelope) { e.CSVSHA256 = [32]byte{} },
		"truncated": func(e *envelope) { e.CSVBytes++ },
		"oversize":  func(e *envelope) { e.CSVBytes = 1<<20 + 1 },
		"remap":     func(e *envelope) { e.Snapshot.Mapping[0].Class = "other" },
		"rebind":    func(e *envelope) { e.Snapshot.Bindings[0].Member.Client = "other" },
		"sequence":  func(e *envelope) { e.Snapshot.Sequence = 1; e.Snapshot.CaptureSequence = 1 },
		"legacy":    func(e *envelope) { e.Snapshot.Samples[0].Observation.Exit = "" },
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().Unix()
			a, csv := example(now, 1)
			b, _ := example(now, 2)
			edit(&b)
			rows, err := runStream(t, append(record(t, a), record(t, b)...), csv+csv)
			if err == nil || len(rows) != 1 || rows[0].DenyAll {
				t.Fatal(rows, err)
			}
		})
	}
	for _, raw := range [][]byte{{}, {0}, {0, 0, 0, 1}, {0, 0, 0, 0}, {255, 255, 255, 255}} {
		rows, err := runStream(t, raw, "")
		if err == nil || len(rows) != 0 {
			t.Fatal(rows, err)
		}
	}
}

func TestStreamExpiryWhileProducerIdle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	e, csv := example(time.Now().Unix(), 1)
	e.HealthSeen -= 7
	e.Observed19 = false
	reader, writer := io.Pipe()
	defer writer.Close()
	output, dst := io.Pipe()
	defer output.Close()
	raw := record(t, e)
	done := make(chan error, 1)
	go func() {
		err := watch(ctx, reader, io.NopCloser(strings.NewReader(csv)), dst)
		dst.CloseWithError(err)
		done <- err
	}()
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(output)
	for i := 0; i < 2; i++ {
		var r routebridge.ShadowReport
		if err := dec.Decode(&r); err != nil || r.Reset || r.DenyAll != (i == 1) || len(r.Decisions) != 1 || r.Decisions[0].Against19 != "" {
			t.Fatal(err, r)
		}
	}
	cancel()
	var r routebridge.ShadowReport
	if err := dec.Decode(&r); err != nil || !r.Reset || !r.DenyAll {
		t.Fatal(err, r)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestStreamTunnelProof(t *testing.T) {
	now := time.Now().Unix()
	for reason, probe := range map[string]*routebridge.TunnelProbe{
		"missing":       nil,
		"link_down":     {},
		"route_missing": {LinkUp: true},
		"unreachable":   {LinkUp: true, RouteReady: true},
		"disabled":      {LinkUp: true, RouteReady: true, Reachable: true},
		"ready":         {LinkUp: true, RouteReady: true, Reachable: true},
	} {
		t.Run(reason, func(t *testing.T) {
			e, csv := example(now, 1)
			e.TunnelExits = []string{"primary"}
			if probe != nil {
				e.Probes = map[string]routebridge.TunnelProbe{"primary": *probe}
			}
			if reason == "disabled" {
				delete(e.Snapshot.Active.Up, "primary")
			}
			rows, err := runStream(t, record(t, e), csv)
			if err != nil || len(rows) != 1 || rows[0].HealthUntil != now+10 || rows[0].Tunnels["primary"] != reason || rows[0].DenyAll != (reason != "ready") {
				t.Fatal(rows, err)
			}
			if reason != "ready" && rows[0].Decisions[0].Target.Exit != "backup" {
				t.Fatal(rows)
			}
		})
	}
	a, csv := example(now, 1)
	a.TunnelExits = []string{"primary"}
	b, _ := example(now, 2)
	rows, err := runStream(t, append(record(t, a), record(t, b)...), csv+csv)
	if !errors.Is(err, routing.ErrScope) || len(rows) != 1 || !rows[0].DenyAll {
		t.Fatal(rows, err)
	}
}
