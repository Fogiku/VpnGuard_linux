package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpnguard/adapters/linuxflow"
	"vpnguard/contracts/classification"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
)

const peerKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

func linuxExample(seen int64, seq, serial uint64, birth int64, mark int) (envelope, string) {
	e, csv := example(seen, seq)
	e.Snapshot.Samples = nil
	w := &e.Snapshot.Witnesses[0]
	w.Connection.ID = fmt.Sprintf("ct-%d", serial)
	w.Serial, w.StartedMS = serial, birth*1000
	tuple := classification.Tuple{Protocol: "tcp", Source: netip.MustParseAddrPort("[2001:db8:1::10]:41004"), Destination: netip.MustParseAddrPort("[2001:db8:2::20]:80")}
	e.Linux = &linuxInput{
		Origin: linuxOrigin{NetNS: 12345, Zone: 7, Ingress: "lan", Marks: map[uint32]routing.Target{
			101: {Action: routing.Route, Exit: "primary"}, 102: {Action: routing.Route, Exit: "backup"},
		}, WireGuard: map[string]linuxflow.Peer{"primary": {Device: "wg1", PublicKey: peerKey}}},
		Fence: e.Snapshot.Policy.Fence, Sequence: seq, Seen: seen, Complete: true,
		Conntrack:        fmt.Sprintf("ipv6 10 tcp 6 300 ESTABLISHED src=2001:db8:1::10 dst=2001:db8:2::20 sport=41004 dport=80 src=2001:db8:2::20 dst=2001:db8:1::10 sport=80 dport=41004 [ASSURED] mark=%d zone=7 id=84672 use=1\n", mark),
		Generations:      map[uint32]lifetime{84672: {Serial: serial, StartedMS: birth * 1000, Tuple: tuple}},
		LatestHandshakes: fmt.Sprintf("wg1\t%s\t%d\n", peerKey, seen-20),
	}
	e.Probes = map[string]routebridge.TunnelProbe{"primary": {LinkUp: true, RouteReady: true, Reachable: true}}
	return e, csv
}

func TestLinuxExitRecovery(t *testing.T) {
	now := time.Now().Unix()
	var meta bytes.Buffer
	var input strings.Builder
	for i, tc := range []struct {
		ago, birth int64
		serial     uint64
		mark       int
		down       bool
	}{{7, 12, 10, 101, false}, {6, 12, 10, 101, true}, {3, 5, 11, 102, true}, {2, 5, 11, 102, false}, {0, 5, 11, 102, false}, {0, 5, 11, 102, false}} {
		e, csv := linuxExample(now-tc.ago, uint64(i+1), tc.serial, now-tc.birth, tc.mark)
		if tc.down {
			e.Linux.LatestHandshakes = ""
		}
		meta.Write(record(t, e))
		input.WriteString(csv)
	}
	rows, err := runStream(t, meta.Bytes(), input.String())
	if err != nil || len(rows) != 6 {
		t.Fatal(err, rows)
	}
	for i, tc := range []struct {
		change                             routing.Change
		observed, desired, tunnel, compare string
	}{
		{routing.Keep, "primary", "primary", "", "same"},
		{routing.Reconnect, "primary", "backup", "lost", "different"},
		{routing.Keep, "backup", "backup", "", "same"},
		{routing.Keep, "backup", "backup", "", "same"},
		{routing.Reconnect, "backup", "primary", "recovered", "different"},
		{routing.Stop, "backup", "", "", "unavailable"},
	} {
		r := rows[i]
		if len(r.Decisions) != 1 {
			t.Fatal(i, r)
		}
		if i == 3 && r.Tunnels["primary"] != "recovering" {
			t.Fatal("failed to hold unstable primary", r)
		}
		d := r.Decisions[0]
		if d.Change != tc.change || d.ObservedExit != tc.observed || d.Target.Exit != tc.desired || r.TunnelChanges["primary"] != tc.tunnel || d.Against19 != tc.compare || r.DenyAll != (tc.change != routing.Keep) {
			t.Fatal(i, r)
		}
	}
	raw, _ := json.Marshal(rows)
	for _, s := range []string{"84672", "wg1", peerKey, "2001:db8", "private.test"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatal("host data in report")
		}
	}
}

func TestLinuxEvidenceBinding(t *testing.T) {
	for name, edit := range map[string]func(*envelope){
		"missing":          func(e *envelope) { e.Linux = nil },
		"namespace":        func(e *envelope) { e.Linux.Origin.NetNS++ },
		"foreign-zone":     func(e *envelope) { e.Linux.Origin.Zone++ },
		"foreign-mark":     func(e *envelope) { e.Linux.Conntrack = strings.Replace(e.Linux.Conntrack, "mark=101", "mark=103", 1) },
		"remap":            func(e *envelope) { e.Linux.Origin.Marks[101] = routing.Target{Action: routing.Direct} },
		"peer-remap":       func(e *envelope) { delete(e.Linux.Origin.WireGuard, "primary") },
		"duplicate-source": func(e *envelope) { e.Snapshot.Samples = []routing.Sample{{Serial: 10}} },
		"truncated":        func(e *envelope) { e.Linux.Complete = false },
		"generation":       func(e *envelope) { e.Linux.Fence.Generation++ },
		"epoch":            func(e *envelope) { e.Linux.Fence.Epoch++ },
		"profile":          func(e *envelope) { e.Linux.Fence.Scope = "other" },
		"ingress":          func(e *envelope) { e.Linux.Origin.Ingress = "wg" },
		"sequence":         func(e *envelope) { e.Linux.Sequence-- },
		"seen":             func(e *envelope) { e.Linux.Seen-- },
		"legacy":           func(e *envelope) { e.Observed19 = false },
		"missing-birth":    func(e *envelope) { e.Linux.Generations = nil },
		"serial-recycled": func(e *envelope) {
			g := e.Linux.Generations[84672]
			g.Serial++
			e.Linux.Generations[84672] = g
			e.Snapshot.Witnesses[0].Serial = g.Serial
			e.Snapshot.Witnesses[0].Connection.ID = "ct-11"
		},
		"wrong-birth": func(e *envelope) { e.Snapshot.Witnesses[0].StartedMS-- },
		"new-event": func(e *envelope) {
			g := e.Linux.Generations[84672]
			g.Tuple.Protocol = "udp"
			e.Linux.Generations[84672] = g
		},
		"future-handshake": func(e *envelope) { e.Linux.LatestHandshakes = fmt.Sprintf("wg1\t%s\t%d\n", peerKey, e.HealthSeen+1) },
		"manual-handshake": func(e *envelope) { p := e.Probes["primary"]; p.Handshake = &e.HealthSeen; e.Probes["primary"] = p },
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().Unix()
			a, csv := linuxExample(now, 1, 10, now-4, 101)
			b, _ := linuxExample(now, 2, 10, now-4, 101)
			edit(&b)
			rows, err := runStream(t, append(record(t, a), record(t, b)...), csv+csv)
			if err == nil || len(rows) != 1 || rows[0].DenyAll {
				t.Fatal(rows, err)
			}
		})
	}
}

func TestLinuxNoPromotion(t *testing.T) {
	now := time.Now().Unix()
	for reason, edit := range map[string]func(*envelope){
		"missing": func(e *envelope) { e.Probes = nil },
		"no_handshake": func(e *envelope) {
			e.Linux.LatestHandshakes = strings.Replace(e.Linux.LatestHandshakes, "wg1", "wg2", 1)
		},
		"unreachable":     func(e *envelope) { p := e.Probes["primary"]; p.Reachable = false; e.Probes["primary"] = p },
		"stale_handshake": func(e *envelope) { e.Linux.LatestHandshakes = fmt.Sprintf("wg1\t%s\t%d\n", peerKey, now-171) },
		"disabled":        func(e *envelope) { delete(e.Snapshot.Active.Up, "primary") },
	} {
		t.Run(reason, func(t *testing.T) {
			e, csv := linuxExample(now, 1, 10, now-4, 101)
			edit(&e)
			delete(e.Snapshot.Active.Up, "backup")
			rows, err := runStream(t, record(t, e), csv)
			if err != nil || len(rows) != 1 || !rows[0].DenyAll || rows[0].Tunnels["primary"] != reason || rows[0].Decisions[0].Target.Reason != routing.NoExit {
				t.Fatal(rows, err)
			}
		})
	}
	e, csv := linuxExample(now, 1, 10, now-4, 101)
	e.Snapshot.Witnesses = nil
	rows, err := runStream(t, record(t, e), csv)
	if err != nil || len(rows) != 1 || !rows[0].DenyAll || rows[0].Decisions[0].Target.Reason != routing.PendingClass {
		t.Fatal(rows, err)
	}
}
