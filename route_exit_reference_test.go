package main

import (
	"fmt"
	"slices"
	"testing"
)

// Exercise the agent's real profile emission, service resolution and egress
// mark selection without invoking the live agent or reading its settings.
func TestAgentExitReference(t *testing.T) {
	m := Routes{Clients: map[string]string{"192.0.2.1": "home", "192.0.2.2": "office"},
		Services: map[string]routeService{"video": {Name: "Video", Domains: []string{"media.example"}}},
		Policy:   map[string]ExitPolicy{"a": {Reserve: "b", IfDown: "block"}, "b": {Reserve: "a", IfDown: "block"}}}
	clients := []WgClient{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}}
	for i, scope := range []string{"home", "office"} {
		m.Profiles = append(m.Profiles, Profile{ID: scope, Rules: []Rule{{ID: "video", Match: "service:video", Exit: []string{"a", "b"}[i]}, {ID: "fallback", Exit: "block", Last: true}}})
	}
	resources := map[string]routeResource{"a": {Mark: 101}, "b": {Mark: 102}, "block": {Mark: 103}}
	for _, dns := range []string{"fresh", "expired"} {
		snapshot := serviceSnapshot{private: map[string]resolvedServices{}}
		for _, client := range clients {
			snapshot.private[client.IP] = resolvedServices{}
			if dns == "fresh" {
				snapshot.private[client.IP]["video"] = []string{"198.51.100.10"}
			}
		}
		winner := map[string]Rule{}
		emitSourcePolicies(m, nil, clients, nil, snapshot, func(src string, r Rule, _ string) {
			if winner[src].ID != "" {
				return
			}
			if !r.Last {
				_, match := resolveRuleMatch(m, r, src, snapshot, map[string]ruleMatch{})
				if match.pendingDNS || !slices.Contains(match.addresses, "198.51.100.10") {
					return
				}
			}
			winner[src] = r
		}, func(string) {}, nil)
		for mask := 0; mask < 4; mask++ {
			c := adaptiveController{available: egressSnapshot{"a": {up: mask&1 != 0}, "b": {up: mask&2 != 0}, "block": {up: true}}}
			d := newRouteDecisions(c, c, resources, m.Policy)
			for _, client := range clients {
				r := winner["ip saddr "+client.IP]
				if r.ID == "" {
					t.Fatal("missing rule")
				}
				for _, proto := range []string{"tcp", "udp"} {
					mark := d.mark(r.Exit, proto == "udp")
					selected := map[int]string{101: "a", 102: "b", 103: "block"}[mark]
					if selected == "" {
						t.Fatal("unknown mark")
					}
					fmt.Printf("VG_COMPARE %s %s %s %d %s %s agent\n", m.ProfileOf(client.IP), proto, dns, mask, r.ID, selected)
				}
			}
		}
	}
}
