package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Measure whether 1.9 can supply an unambiguous nDPI service hint, before
// DNS, ML and route policy. All identifiers and protocol pairs are fixtures.
func TestAgentDPIReference(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		for _, name := range []string{"youtube", "discord"} {
			for _, scenario := range []string{"confirmed", "unknown", "lost", "reuse", "port", "unconfirmed", "duplicate", "unmapped"} {
				service, reason := agentDPIReference(t, proto, name, scenario)
				want := "none"
				if scenario == "confirmed" || scenario == "unmapped" || scenario == "unconfirmed" {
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

func agentDPIReference(t *testing.T, proto, name, scenario string) (string, string) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	c := dpiCapture{Source: "lan0", Version: "4.2.0", GuessDisabled: true, Start: now.Add(-3 * time.Second), End: now}
	number := map[string]int{"tcp": 6, "udp": 17}[proto]
	label := map[string]string{"youtube": "7.124,HTTP.YouTube", "discord": "91.105,TLS.Discord"}[name]
	port := 41000
	switch scenario {
	case "unknown":
		label = "0,Unknown"
	case "port":
		port++
	case "unmapped":
		label = "999," + strings.Split(label, ",")[1]
	}
	const header = "#flow_id,protocol,first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,ndpi_proto_num,ndpi_proto\n"
	line := fmt.Sprintf(",%d,%d.000,%d.000,192.0.2.1,%d,198.51.100.10,443,%s\n", number, now.Unix()-2, now.Unix()-1, port, label)
	csv := header + "0" + line
	if scenario == "duplicate" {
		csv += "1" + line
	}
	observed, err := parseNDPI42CSV(csv, c)
	if err != nil {
		if scenario != "duplicate" {
			t.Fatal(err)
		}
		return "none", "invalid"
	}
	id, reply := uint32(51), true
	row := flowRow{Protocol: proto, Source: "192.0.2.1", Destination: "198.51.100.10", SourcePort: 41000, DestinationPort: 443, ConntrackID: &id, Mark: 1 << 16, SeenReply: &reply}
	life := flowLifetime{Generation: "e:1", ObservedNewAt: float64(now.Unix() - 6), Row: row}
	before := dpiBoundary{At: c.Start, Frame: flowEventFrame{Epoch: "e", Rows: []flowLifetime{life}}}
	after := dpiBoundary{At: c.End, Frame: flowEventFrame{Epoch: "e", Rows: []flowLifetime{life}}}
	switch scenario {
	case "lost":
		after.Frame.Rows = nil
	case "reuse":
		after.Frame.Rows[0].Generation = "e:2"
		after.Frame.Rows[0].ObservedNewAt = float64(now.Unix() - 1)
	}
	bindings := bindDPIBatch(observed, c, before, after)
	if len(bindings) == 0 {
		return "none", "unbound"
	}
	after.Frame.DrainedAtNs = now.UnixNano()
	m := flowModule{sampleInterface: c.Source, rows: []flowRow{row}, at: now, events: &flowEventSession{last: now, frame: after.Frame}, bindings: bindings}
	samples := verifiedDPISamples(m.rows, m.snapshotLabels(), map[string]string{row.Source: "lan:lan0/client"}, now)
	if len(samples) != 1 {
		t.Fatal("missing verified sample", proto, name, scenario)
	}
	if samples[0].hint.ambiguous {
		return "none", "ambiguous"
	}
	service := strings.ToLower(dpiServiceName(samples[0].hint.label))
	if service == "" {
		t.Fatal("unrecognized service")
	}
	return service, "eligible"
}
