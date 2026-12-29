package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"vpnguard/adapters/ndpi42"
	"vpnguard/contracts/classification"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
)

// Independent replay through the Linux reader, CSV adapter, classifier,
// policy and shadow report. Protocol numbers are synthetic test mappings.
func TestCoreDPIReference(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		for _, name := range []string{"youtube", "discord"} {
			for _, scenario := range []string{"confirmed", "unknown", "lost", "reuse", "port", "unconfirmed", "duplicate", "unmapped"} {
				service, reason := coreDPIReference(t, proto, name, scenario)
				want := "none"
				if scenario == "confirmed" {
					want = name
				}
				if service != want {
					t.Fatalf("%s %s %s: got %s (%s), want %s", proto, name, scenario, service, reason, want)
				}
				fmt.Printf("VG_DPI %s %s %s %s %s\n", proto, name, scenario, service, reason)
			}
		}
	}
}

func coreDPIReference(t *testing.T, proto, name, scenario string) (string, string) {
	t.Helper()
	now := time.Now().Unix()
	number := map[string]int{"tcp": 6, "udp": 17}[proto]
	id, label := "7.124", "HTTP.YouTube"
	if name == "discord" {
		id, label = "91.105", "TLS.Discord"
	}
	e, _ := example(now, 1)
	s := &e.Snapshot
	s.Capture.StartMS = (now - 3) * 1000
	s.Samples = nil
	s.Mapping = []routebridge.Mapping{{ProtocolID: id, Label: label, Class: name}}
	src, dst := netip.MustParseAddrPort("192.0.2.1:41000"), netip.MustParseAddrPort("198.51.100.10:443")
	s.Bindings[0].Source = src.Addr()
	rule := &s.Policy.Rules[0]
	rule.Src, rule.Dst = netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("0.0.0.0/0")
	rule.ID, rule.Class, rule.Protocol = name, name, proto
	// Any fallback to the default path would violate pending-class handling.
	s.Policy.Default = routing.Target{Action: routing.Direct}
	life := lifetime{Serial: 10, StartedMS: (now - 6) * 1000, Tuple: classification.Tuple{Protocol: proto, Source: src, Destination: dst}}
	if scenario == "reuse" {
		life.Serial++
		life.StartedMS = (now - 1) * 1000
	}
	w := &s.Witnesses[0]
	w.Serial, w.StartedMS = life.Serial, life.StartedMS
	w.Connection.ID = fmt.Sprintf("ct-%d", life.Serial)
	w.Connection.SrcPort = src.Port()
	flow := &w.Connection.Flow
	flow.Src, flow.Dst, flow.DstPort = src.Addr(), dst.Addr(), dst.Port()
	flow.Protocol, flow.Class = proto, name
	state := ""
	if proto == "tcp" {
		state = "ESTABLISHED "
	}
	e.Linux = &linuxInput{
		Origin: linuxOrigin{NetNS: 12345, Ingress: "lan", Marks: map[uint32]routing.Target{
			65536:  {Action: routing.Route, Exit: "primary"},
			131072: {Action: routing.Route, Exit: "backup"},
		}},
		Fence: s.Policy.Fence, Sequence: 1, Seen: now, Complete: true, Generations: map[uint32]lifetime{51: life},
		Conntrack: fmt.Sprintf("ipv4 2 %s %d 300 %ssrc=192.0.2.1 dst=198.51.100.10 sport=41000 dport=443 src=198.51.100.10 dst=192.0.2.1 sport=443 dport=41000 [ASSURED] mark=65536 id=51 use=1\n", proto, number, state),
	}
	port := 41000
	switch scenario {
	case "unknown":
		id, label = "0", "Unknown"
	case "port":
		port++
	case "lost":
		e.Linux.Generations = nil
	case "unconfirmed":
		s.Witnesses = nil
	case "unmapped":
		id = "999"
	}
	const header = "#flow_id,protocol,first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,ndpi_proto_num,ndpi_proto\n"
	line := fmt.Sprintf(",%d,%d.000,%d.000,192.0.2.1,%d,198.51.100.10,443,%s,%s\n", number, now-2, now-1, port, id, label)
	csv := header + "0" + line
	if scenario == "duplicate" {
		csv += "1" + line
	}
	e.CSVBytes, e.CSVSHA256 = len(csv), sha256.Sum256([]byte(csv))
	reports, err := runStream(t, record(t, e), csv)
	if err != nil {
		if len(reports) != 0 {
			t.Fatal("unexpected permit on rejected input")
		}
		switch {
		case scenario == "lost" && errors.Is(err, routing.ErrConflict):
			return "none", "lost"
		case scenario == "reuse" && errors.Is(err, routing.ErrStale):
			return "none", "stale"
		case scenario == "duplicate" && errors.Is(err, ndpi42.ErrExport):
			return "none", "invalid"
		default:
			t.Fatal(proto, name, scenario, err)
		}
	}
	if len(reports) != 1 || len(reports[0].Decisions) != 1 || !reports[0].Shadow || reports[0].Reset {
		t.Fatal("invalid review sequence")
	}
	r := reports[0]
	decision := r.Decisions[0]
	if decision.Classification == routebridge.Confirmed {
		if r.DenyAll || decision.Change != routing.Keep || decision.Target.Exit != "primary" || decision.Target.Action != routing.Route {
			t.Fatal(decision)
		}
		return decision.Target.RuleID, string(decision.Classification)
	}
	if !r.DenyAll || decision.Target.Reason != routing.PendingClass || decision.Target.Action != routing.Block {
		t.Fatal("unconfirmed classification reached fallback", decision)
	}
	return "none", string(decision.Classification)
}
