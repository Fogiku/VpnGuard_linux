package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

func orderedLANPolicies(model Routes, zones []IngressZone) []lanNetwork {
	var list []lanNetwork
	for id, object := range model.LAN {
		if p := lanPrefix(id); (object.Type == "device" || object.Type == "network") && lanZoneCovers(zones, object.Interface, p) {
			list = append(list, lanNetwork{id, p, object})
		}
	}
	slices.SortFunc(list, func(a, b lanNetwork) int {
		if a.Prefix.Bits() == b.Prefix.Bits() {
			return strings.Compare(a.ID, b.ID)
		}
		return b.Prefix.Bits() - a.Prefix.Bits()
	})
	return list
}

func (n lanNetwork) match() string {
	return fmt.Sprintf("iifname %q ip saddr %s", n.Object.Interface, n.Prefix)
}

func lanPolicyRules(policies []lanNetwork, model Routes, topo lanTopology) (guard, access, geo string) {
	var verify, admit, country strings.Builder
	for _, entry := range policies {
		object := entry.Object
		src := entry.match()
		via, valid := topo.path(object.Interface, entry.Prefix)
		if !valid || via != object.Via {
			fmt.Fprintf(&verify, "    %s counter drop comment \"LAN return path changed\"\n", src)
		}
		mac := object.MAC
		if via != "" {
			if router := model.LAN[via]; router.Type == "router" && router.Interface == object.Interface {
				mac = router.MAC
			}
		}
		if mac != "" {
			fmt.Fprintf(&verify, "    %s ether saddr != %s counter drop comment \"LAN MAC mismatch\"\n", src, mac)
		}
		switch object.Access {
		case "allow":
			fmt.Fprintf(&admit, "    %s return\n", src)
		case "block":
			fmt.Fprintf(&admit, "    %s counter drop comment \"LAN access denied\"\n", src)
		}
		if object.Country != "" {
			fmt.Fprintf(&country, "    %s goto app_geo_%s\n", src, object.Country)
		}
	}
	return verify.String(), admit.String(), country.String()
}

func lanLocalDestinations(previous []string, topology lanTopology, policies []lanNetwork, zones []IngressZone) []string {
	local := slices.Clone(previous)
	for _, entry := range policies {
		if via, ok := topology.path(entry.Object.Interface, entry.Prefix); ok && via == entry.Object.Via {
			local = append(local, entry.Prefix.String())
		}
	}
	for _, zone := range zones {
		if zone.Role != "lan" && zone.Role != "transit" {
			continue
		}
		for _, raw := range topology.interfaces[zone.Interface].Addresses {
			if prefix, err := netip.ParsePrefix(raw); err == nil && privateIngressPrefix(prefix) {
				local = append(local, prefix.Masked().String())
			}
		}
	}
	slices.Sort(local)
	// nft accepts an interval literal only when the elements do not overlap.
	var result []string
	local = slices.Compact(local)
	for _, raw := range local {
		prefix := netip.MustParsePrefix(raw)
		if slices.ContainsFunc(local, func(other string) bool {
			p := netip.MustParsePrefix(other)
			return p.Bits() < prefix.Bits() && p.Contains(prefix.Addr())
		}) {
			continue
		}
		result = append(result, raw)
	}
	return result
}

// An observed Ethernet source needs a configured ingress before its
// original traffic may transit. Replies to already tracked traffic still
// return over a shared port that also serves as the WAN.
func lanAdmissionChain(zones []IngressZone) string {
	var b strings.Builder
	b.WriteString("  chain lan_admission {\n    meta nfproto ipv6 counter drop\n    ct direction reply ct state { established, related } return\n")
	for _, zone := range zones {
		if zone.Role == "lan" || zone.Role == "transit" {
			fmt.Fprintf(&b, "    %s meta mark != 0 return\n", ingressSource(zone))
		}
	}
	b.WriteString("    counter drop comment \"LAN source not admitted\"\n  }\n")
	return b.String()
}
