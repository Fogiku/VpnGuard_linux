package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClientPathPrivacyAndPolicy(t *testing.T) {
	zones := []IngressZone{{Interface: "privateLAN", Sources: []string{"192.168.9.0/24"}}}
	topology := pathTopology{Zones: zones, WG: "privateWG", Subnet: "10.1.1.0/24", Pin: true,
		Interfaces: map[string]string{"meduza": "privateVPN", "direct": "privateWAN", "zapret": "privateWAN", "secret": "privateExtra"},
		Resources:  append(legacyRouteResources(), routeResource{Owner: "secret", Mark: 32})}
	model := Routes{Profiles: []Profile{{ID: "secret"}}}
	lan := pathObservation{Source: "192.168.9.1", Destination: "203.0.113.1", DestinationPort: 45278, Ingress: "privateLAN", Exit: "privateWAN", Protocol: "tcp", Tag: "secret", Expected: 17, Pin: 19, Tx: 3, Rx: 2}
	wg := lan
	wg.Source, wg.Ingress, wg.Exit, wg.Pin = "10.1.1.2", "privateWG", "privateVPN", 17
	v6 := lan
	v6.Source = "2001:db8::1"
	v6.Rx = 0
	v6.Asymmetric = 1
	other := wg
	other.Exit = "privateExtra"
	other.DestinationPort++
	other.Pin = 32
	other.Tag = "secret2"
	rows := topology.describe([]pathObservation{lan, wg, v6, other}, model)
	if len(rows) != 4 {
		t.Fatal(rows)
	}
	a, b, c, d := rows[0], rows[1], rows[2], rows[3]
	if a.Endpoint == 0 || b.Endpoint != a.Endpoint || d.Endpoint == a.Endpoint || c.Endpoint != 0 {
		t.Fatal(rows)
	}
	if a.Actual != "wan" || a.Pin != "zapret" || a.PinMatch == nil || !*a.PinMatch || a.PolicyMatch == nil || *a.PolicyMatch {
		t.Fatal(a)
	}
	if b.Ingress != "wg" || a.Client == b.Client || a.Profile != b.Profile || a.Rule != b.Rule || b.PolicyMatch == nil || !*b.PolicyMatch {
		t.Fatal(a, b)
	}
	if c.Family != 6 || c.Expected != "" || c.Pin != "" || c.Profile != 0 || c.Asymmetric != 1 {
		t.Fatal(c)
	}
	if d.Client != b.Client || d.Rule == b.Rule || d.Actual != "vpn-1" || d.Pin != "vpn-1" {
		t.Fatal(d)
	}
	data, _ := json.Marshal(rows)
	for _, key := range []string{"private", "secret", "192.168.", "10.1.1.", "2001:", "203.0.113", "45278"} {
		if strings.Contains(string(data), key) {
			t.Fatal(string(data))
		}
	}
	topology.Zones[0].Shared = true
	topology.WG = ""
	invalid := lan
	invalid.Source = wg.Source
	if rows := topology.describe([]pathObservation{invalid, wg, v6}, model); len(rows) != 0 {
		t.Fatal(rows)
	}
	topology.Pin = false
	if topology.describe([]pathObservation{lan}, model)[0].Pin != "" {
		t.Fatal("stale pin")
	}
}
