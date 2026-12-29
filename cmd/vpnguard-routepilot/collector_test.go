package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	lf "vpnguard/adapters/linuxflow"
	"vpnguard/internal/core/routebridge"
)

func TestFeedShadow(t *testing.T) {
	for _, tc := range []string{"primary", "backup", "both-down", "wrong-source", "duplicate-input", "observation-only", "truncated", "wrong-sequence", "gap"} {
		t.Run(tc, func(t *testing.T) {
			now := time.Now().Unix()
			env, csv := journalExample(now, 1, 1, now-4, 101, 1, notice(1, now-4, false, 101))
			l := env.Linux
			c := lf.FeedConfig{NetNS: 12345, Stream: 37, Scope: l.Fence.Scope, Ingress: "lan", Interface: "vglan", Zone: 7,
				Clients: []netip.Addr{env.Snapshot.Bindings[0].Source},
				Tunnels: map[string]lf.Endpoint{"primary": {Peer: l.Origin.WireGuard["primary"], Echo: netip.MustParseAddrPort("10.55.0.2:7777")}}}
			f := lf.Feed{Config: c, Sequence: 1, Conntrack: l.Conntrack, LatestHandshakes: l.LatestHandshakes, Journal: *l.Journal,
				Probes: map[string]lf.Probe{"primary": {LinkUp: true, RouteReady: true, Reachable: true}}}
			env.Collector = &c
			env.Probes, env.HealthSeen = nil, 0
			l.Seen, l.Complete, l.Journal, l.Conntrack, l.LatestHandshakes = 0, false, nil, "", ""
			switch tc {
			case "backup", "both-down":
				f.Probes["primary"] = lf.Probe{LinkUp: true, RouteReady: true}
				if tc == "both-down" {
					delete(env.Snapshot.Active.Up, "backup")
				}
			case "wrong-source":
				f.Config.Interface = "other"
			case "duplicate-input":
				l.Conntrack = f.Conntrack
			case "observation-only":
				f.Journal.Events[0].ObservationOnly = true
			case "wrong-sequence":
				f.Sequence++
			case "gap":
				f.Journal.Through++
			}
			var sensor, out bytes.Buffer
			if err := lf.WriteFeed(&sensor, f); err != nil {
				t.Fatal(err)
			}
			if tc == "truncated" {
				sensor.Truncate(sensor.Len() - 1)
			}
			err := watchFeed(t.Context(), io.NopCloser(bytes.NewReader(record(t, env))), io.NopCloser(strings.NewReader(csv)), io.NopCloser(&sensor), &out)
			if tc != "primary" && tc != "backup" && tc != "both-down" {
				if err == nil || out.Len() != 0 {
					t.Fatal("untrusted sample published", err, out.String())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var row routebridge.ShadowReport
			if err = json.NewDecoder(&out).Decode(&row); err != nil || len(row.Decisions) != 1 {
				t.Fatal(row, err)
			}
			d := row.Decisions[0]
			if d.ObservedExit != "primary" || d.Target.RuleID != "video" || d.Target.Reason == "" || strings.Contains(out.String(), peerKey) {
				t.Fatal(d)
			}
			if tc == "primary" && (d.Against19 != "same" || d.Target.Exit != "primary") ||
				tc == "backup" && (d.Against19 != "different" || d.Target.Exit != "backup") ||
				tc == "both-down" && (!row.DenyAll || d.Target.Exit != "") {
				t.Fatal(d)
			}
		})
	}
}
