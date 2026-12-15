package main

import (
	"fmt"
	"slices"
	"strings"
)

type ruleMatch struct {
	addresses, ports []string
	pendingDNS       bool
	missing          []string
}

func resolveRuleMatch(model Routes, r Rule, src string, services serviceSnapshot, matches map[string]ruleMatch) (string, ruleMatch) {
	text := ruleCondition(model, r)
	id, service := serviceID(r)
	cacheKey := text
	peer := ""
	if service {
		if ip, ok := strings.CutPrefix(src, "ip saddr "); ok && services.private[ip] != nil {
			peer = ip
		}
		cacheKey = "service:" + id + "@" + peer
	}
	match, found := matches[cacheKey]
	if !found {
		if service {
			match.addresses, match.ports, match.missing = resolveServiceIPs(model.Services[id], services.addresses(peer, id))
			match.pendingDNS = len(match.addresses) == 0
		} else {
			match.addresses, match.ports, _ = resolveMatch(text, true, &match.missing)
			if len(match.addresses) == 0 {
				for _, token := range matchTokens(text) {
					if reDomain.MatchString(strings.ToLower(strings.TrimSpace(token))) {
						match.pendingDNS = true
						break
					}
				}
			}
		}
		matches[cacheKey] = match
	}
	return text, match
}

// Explicit overrides precede profile rules. Per-source defaults replace
// only the profile default. Shared and private DNS follow the same order.
func emitSourcePolicies(model Routes, zones []IngressZone, clients []WgClient, lanPolicies []lanNetwork, services serviceSnapshot, emit func(string, Rule, string), addSet func(string), emitML func(string, Rule, string)) {
	profileRules := func(p Profile, src, prefix string, ips []string) {
		for _, r := range p.Rules {
			if !r.Last {
				emit(src, r, prefix+"_"+r.ID)
			}
		}
		// Speculative matches may replace only a fallback. Emit them
		// after every explicit rule, including rules later in the profile.
		if emitML != nil {
			for _, ip := range ips {
				for _, r := range model.Overrides[ip] {
					emitML("ip saddr "+ip, r, "ov_"+ip+"_"+r.ID)
				}
			}
			for _, r := range p.Rules {
				emitML(src, r, prefix+"_"+r.ID)
			}
		}
		for _, ip := range ips {
			for _, r := range model.Overrides[ip] {
				if r.Last {
					emit("ip saddr "+ip, r, "ov_"+ip+"_"+r.ID)
				}
			}
		}
		for _, r := range p.Rules {
			if r.Last {
				emit(src, r, prefix+"_"+r.ID)
			}
		}
	}
	members := map[string][]string{}
	sources := append(slices.Clone(clients), lanPolicyClients(model, zones)...)
	var extra []string
	for ip := range services.private {
		if !slices.ContainsFunc(sources, func(c WgClient) bool { return c.IP == ip }) {
			extra = append(extra, ip)
		}
	}
	slices.Sort(extra)
	for _, ip := range extra {
		sources = append(sources, WgClient{IP: ip})
	}
	for _, c := range sources {
		if c.Off {
			continue
		}
		for _, r := range model.Overrides[c.IP] {
			if !r.Last {
				emit("ip saddr "+c.IP, r, "ov_"+c.IP+"_"+r.ID)
			}
		}
		p := lanProfile(model, zones, c.IP)
		if services.private[c.IP] != nil && p != globalEgressID {
			// Private DNS clients get the same precedence, with only their
			// resolver's service addresses. Never join the shared profile set.
			for _, profile := range model.Profiles {
				if profile.ID != p {
					continue
				}
				src := "ip saddr " + c.IP
				profileRules(profile, src, privateRulePrefix(c.IP, p), []string{c.IP})
				break
			}
			continue
		}
		members[p] = append(members[p], c.IP)
	}
	for _, p := range model.Profiles {
		if len(members[p.ID]) == 0 {
			continue
		}
		addSet(fmt.Sprintf("  set c_%s { type ipv4_addr; elements = { %s } }", reID.ReplaceAllString(p.ID, "_"), strings.Join(members[p.ID], ", ")))
		src := "ip saddr @c_" + reID.ReplaceAllString(p.ID, "_")
		profileRules(p, src, p.ID, members[p.ID])
	}
	for _, ip := range members[globalEgressID] {
		src := "ip saddr " + ip
		if emitML != nil {
			for _, r := range model.Overrides[ip] {
				emitML(src, r, "ov_"+ip+"_"+r.ID)
			}
		}
		for _, r := range model.Overrides[ip] {
			if r.Last {
				emit(src, r, "ov_"+ip+"_"+r.ID)
			}
		}
		emit(src, Rule{Exit: globalEgressID, Last: true}, "lan_global_fallback")
	}
	for _, network := range lanPolicies {
		if network.Object.Type != "network" || network.Object.Profile == "" {
			continue
		}
		for _, p := range model.Profiles {
			if p.ID == network.Object.Profile {
				profileRules(p, network.match(), "lan_"+network.ID, nil)
			}
		}
	}
	if model.Global != nil {
		for _, network := range lanPolicies {
			if network.Object.Type == "network" {
				emit(network.match(), Rule{Exit: globalEgressID, Last: true}, "lan_global_fallback")
			}
		}
	}
	if len(zones) != 0 && len(model.Profiles) != 0 {
		profileRules(model.Profiles[0], "iifname "+ingressInterfaces(zones), "lan/"+model.Profiles[0].ID, nil)
	}
}

// Use the same observation for classification, pinned-flow guards and
// table installation, even if resolving a rule's domain takes time.
type compiledEgress struct {
	identity string
	resource routeResource
	config   *Exit
	up       bool
}

func snapshotRouteExits(model Routes, byOwner map[string]routeResource, expected map[uint32]string) ([]compiledEgress, egressSnapshot, map[string]string) {
	var exits []compiledEgress
	available := make(egressSnapshot)
	interfaces := make(map[string]string)
	for _, m := range egressProviders() {
		r, assigned := byOwner[m.ID()]
		if !assigned {
			continue
		}
		e := m.Exit()
		ex := compiledEgress{resource: r, identity: recoveryIdentity(m)}
		if e != nil {
			config := *e
			ex.config = &config
			ex.up = m.Ready() && !model.Policy[r.Owner].Disabled
			if ex.up && r.Table != "" && config.Iface != "" {
				expected[r.Mark] = config.Iface
			}
			if !config.TCPOnly || model.Global.StrictGeo() {
				interfaces[r.Owner] = config.Iface
			}
			available[r.Owner] = egressStatus{name: m.Name(), up: ex.up}
		}
		exits = append(exits, ex)
	}
	return exits, available, interfaces
}
