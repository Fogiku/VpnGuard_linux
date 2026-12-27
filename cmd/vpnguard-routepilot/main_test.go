package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpnguard/adapters/ndpi42"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
)

func TestShadow(t *testing.T) {
	now := time.Now().Unix()
	f := routing.Fence{Scope: "home", Base: 1, Generation: 2, Epoch: 1}
	m := routing.Member{Client: "one", Ingress: "lan"}
	all := netip.MustParsePrefix("0.0.0.0/0")
	rule := routing.Rule{ID: "video", Source: "manual", Class: "youtube", Priority: 1, Direction: "out", Protocol: "tcp", Src: all, Dst: all, Target: routing.Target{Action: routing.Route, Exit: "a"}}
	policy := routing.Candidate{Fence: f, Members: []routing.Member{m}, Rules: []routing.Rule{rule}, Default: routing.Target{Action: routing.Block}}
	flow := routing.Flow{Member: m, Class: "youtube", Direction: "out", Protocol: "tcp", Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("198.51.100.20"), DstPort: 80}
	c := routing.Connection{ID: "c1", SrcPort: 41004, Flow: flow}
	sample := routing.Sample{Serial: 5, Observation: routing.ConnectionObservation{Connection: c, Actual: routing.Route, Exit: "a", Seen: now, Until: now + 50}}
	req := request{
		Policy: policy, Active: routing.ActivePolicy{Fence: f, From: now - 5, Until: now + 60, Up: map[string]bool{"a": true}}, Sequence: 1,
		Bindings: []routebridge.Binding{{Member: m, Source: flow.Src}}, Samples: []routing.Sample{sample},
		Witnesses: []routebridge.Witness{{Serial: 5, Connection: c, StartedMS: now*1000 - 5000, ConfirmedMS: now * 1000}},
		Mapping:   []routebridge.Mapping{{ProtocolID: "7.124", Label: "HTTP.YouTube", Class: "youtube"}},
		Producer:  "runner", Ingress: "lan", Capture: ndpi42.Capture{Producer: "runner", Ingress: "lan", Version: "4.2.0", GuessDisabled: true, StartMS: now*1000 - 5000, EndMS: now * 1000},
		CaptureFence: f, CaptureSequence: 1,
	}
	input := fmt.Sprintf("#flow_id,protocol,first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,ndpi_proto_num,ndpi_proto,server_name_sni\n3,6,%d.000,%d.000,192.0.2.10,41004,198.51.100.20,80,7.124,HTTP.YouTube,sensitive.test\n", now-2, now-1)
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = review(t.Context(), bytes.NewReader(body), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	var r report
	if json.Unmarshal(out.Bytes(), &r) != nil || r.DenyAll || !r.Shadow || len(r.Decisions) != 1 || r.Decisions[0].Target.RuleID != "video" || r.Decisions[0].Classification != routebridge.Confirmed || strings.Contains(out.String(), "192.0.2") || strings.Contains(out.String(), "sensitive") {
		t.Fatal(out.String())
	}
	out.Reset()
	duplicate := strings.Replace(string(body), "{", "{\"Sequence\":2,", 1)
	if err = review(t.Context(), strings.NewReader(duplicate), strings.NewReader(input), &out); err == nil || out.Len() != 0 {
		t.Fatal("duplicate key")
	}
	req.Witnesses = nil
	body, _ = json.Marshal(req)
	if err = review(t.Context(), bytes.NewReader(body), strings.NewReader(input), &out); err != nil || json.Unmarshal(out.Bytes(), &r) != nil || !r.DenyAll || r.Decisions[0].Target.Reason != routing.PendingClass {
		t.Fatal("unconfirmed", err)
	}
}
