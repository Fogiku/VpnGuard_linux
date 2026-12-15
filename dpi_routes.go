package main

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const dpiRouteTTL = 45 * time.Second

var dpiRouteLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}(\.[a-z0-9][a-z0-9_-]{0,47})?$`)

func dpiRuleLabel(rule Rule) (string, bool, error) {
	text := strings.ToLower(strings.TrimSpace(rule.Match))
	label, ok := strings.CutPrefix(text, "dpi:")
	if !ok {
		return "", false, nil
	}
	if rule.Last || rule.Preset != "" || !dpiRouteLabel.MatchString(label) || label == "unknown" {
		return "", true, fmt.Errorf("нужно отдельное условие dpi:протокол без пресета и признака «Всё остальное»")
	}
	return label, true, nil
}

type dpiRouteKey struct {
	source, destination, protocol string
	port                          int
}

type dpiRouteHint struct {
	label     string
	owner     string
	expires   time.Time
	ambiguous bool
}

var dpiRoutes struct {
	sync.Mutex
	hints map[dpiRouteKey]dpiRouteHint
}

func dpiRoutingEnabled() bool {
	return cfgBool("net.pinFlows", false) && cfgBool("flows.enabled", false) &&
		cfgBool("flows.eventsEnabled", false) && cfgBool("flows.dpiEnabled", false)
}

func hasServiceLearning(m Routes) bool {
	for id := range m.ActiveServiceIDs() {
		if m.Services[id].LearnDPI != "" {
			return true
		}
	}
	return false
}

func configuredDPIRules(rt Routes) bool {
	for _, app := range rt.Applications {
		if app.DPI != "" {
			return true
		}
	}
	for _, profile := range rt.Profiles {
		for _, rule := range profile.Rules {
			if _, ok, _ := dpiRuleLabel(rule); ok {
				return true
			}
		}
	}
	for _, rules := range rt.Overrides {
		for _, rule := range rules {
			if _, ok, _ := dpiRuleLabel(rule); ok {
				return true
			}
		}
	}
	return false
}

// A WG public key identifies the peer. On Ethernet, require recent packet
// evidence on the admitted interface, including an unambiguous source MAC.
// Neither a neighbour entry nor an IP assignment is packet evidence.
func dpiSourceOwners(model Routes, zones []IngressZone, peers []WgClient, now time.Time) map[string]string {
	owners := make(map[string]string, len(peers))
	for _, c := range peers {
		if !c.Off && c.Pub != "" {
			owners[c.IP] = c.Pub
		}
	}
	if len(zones) == 0 {
		return owners
	}
	for _, obs := range lanObservationsAt(now.Unix()) {
		if obs.packets == 0 || lanPrefix(obs.IP).Bits() != 32 || obs.Conflict || !validLANMAC(obs.LinkMAC) || !recentLANActivity(obs.Last, now.Unix()) ||
			!lanZoneCovers(zones, obs.Interface, lanPrefix(obs.IP)) {
			continue
		}
		object := model.LAN[obs.IP]
		if object.Type == "router" || object.Via != "" || object.Interface != "" && object.Interface != obs.Interface ||
			object.MAC != "" && object.MAC != obs.LinkMAC {
			continue
		}
		owners[obs.IP] = "lan:" + obs.Interface + "/" + obs.LinkMAC
	}
	return owners
}

func dpiSourceInterface(owner string) string {
	if lan, ok := strings.CutPrefix(owner, "lan:"); ok {
		iface, _, _ := strings.Cut(lan, "/")
		return iface
	}
	return activeWGInterface()
}

// An IP can be reassigned before the next refresh. Check the L2 identity
// on the packet itself in addition to the owner check at compilation.
// Place this last so conntrack replay needs L2 data only for a matching tuple.
func dpiSourceGuard(owner string) string {
	if lan, ok := strings.CutPrefix(owner, "lan:"); ok {
		iface, mac, _ := strings.Cut(lan, "/")
		return fmt.Sprintf(" iifname %q ether saddr %s", iface, mac)
	}
	return ""
}

// Only confirmed, active original client flows can inform subsequent connections.
// A conflicting label for the same endpoint suppresses the hint until expiry.
func updateVerifiedHints(samples []dpiSample, usable bool, now time.Time) bool {
	dpiRoutes.Lock()
	defer dpiRoutes.Unlock()
	if !usable {
		changed := len(dpiRoutes.hints) != 0
		dpiRoutes.hints = nil
		return changed
	}
	if dpiRoutes.hints == nil {
		dpiRoutes.hints = make(map[dpiRouteKey]dpiRouteHint)
	}
	changed := false
	for key, hint := range dpiRoutes.hints {
		if !hint.expires.After(now) {
			delete(dpiRoutes.hints, key)
			changed = changed || !hint.ambiguous
		}
	}
	for _, sample := range samples {
		key, hint := sample.key, sample.hint
		owner, expires, label := hint.owner, hint.expires, hint.label
		old, exists := dpiRoutes.hints[key]
		if !exists && len(dpiRoutes.hints) >= 128 {
			continue
		}
		if exists && old.owner == owner {
			hint.ambiguous = old.ambiguous || old.label != label
			if old.expires.After(expires) {
				hint.expires = old.expires
			}
		}
		if old != hint {
			dpiRoutes.hints[key] = hint
			changed = true
		}
	}
	return changed
}

func (m *flowModule) publishDPIRouteHints() {
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	zones, _ := configuredIngress()
	now := time.Now()
	owners := dpiSourceOwners(model, zones, wgMod.Clients(), now)
	view := m.pageSnapshot()
	_, continuity := view.events.dpiBoundary()
	usable := dpiRoutingEnabled() && continuity == nil && !view.truncated && !view.at.IsZero()
	labels := view.snapshotLabels()
	samples := verifiedDPISamples(view.rows, labels, owners, now)
	changed := updateVerifiedHints(samples, usable, now) && configuredDPIRules(model)
	if hasServiceLearning(model) {
		dpiRoutes.Lock()
		hints := maps.Clone(dpiRoutes.hints)
		dpiRoutes.Unlock()
		changed = learnedServices.update(model, zones, samples, hints, now) || changed
		changed = learnedServices.updateML(model, zones, owners, samples, hints, view.behavior, usable, now) || changed
	}
	if changed {
		applySoonWithHistory("обновилась классификация nDPI", false)
	}
}

type dpiRouteMatch struct {
	protocol, expression string
}

func dpiMatches(label string, owners map[string]string, now time.Time) []dpiRouteMatch {
	dpiRoutes.Lock()
	defer dpiRoutes.Unlock()
	var conditions []dpiRouteMatch
	for key, hint := range dpiRoutes.hints {
		if !hint.ambiguous && hint.expires.After(now) && hint.label == label && hint.owner == owners[key.source] && hint.owner != "" {
			conditions = append(conditions, key.match(hint.owner, hint.expires))
		}
	}
	slices.SortFunc(conditions, func(a, b dpiRouteMatch) int { return strings.Compare(a.expression, b.expression) })
	return conditions
}

type dpiSample struct {
	key         dpiRouteKey
	hint        dpiRouteHint
	observation dpiObservation
}

func verifiedDPISamples(rows []flowRow, labels map[dpiRowKey]dpiObservation, owners map[string]string, now time.Time) []dpiSample {
	if len(labels) == 0 {
		return nil
	}
	samples := make([]dpiSample, 0, len(labels))
	for _, row := range rows {
		if row.ConntrackID == nil || row.Zone != 0 || row.SeenReply == nil || !*row.SeenReply ||
			(row.Protocol != "tcp" && row.Protocol != "udp") || row.DestinationPort < 1 || row.DestinationPort > 65535 {
			continue
		}
		observation, ok := labels[dpiKey(row)]
		if !ok || observation.Source == "" || observation.Last.After(now) ||
			now.Sub(observation.Last) >= dpiRouteTTL || row.Mark&0x00ff0000 == 0 {
			continue
		}
		src, err := netip.ParseAddr(row.Source)
		if err != nil || !src.Is4() {
			continue
		}
		dst, err := netip.ParseAddr(row.Destination)
		if err != nil || !dst.Is4() || !dst.IsGlobalUnicast() {
			continue
		}
		key := dpiRouteKey{src.String(), dst.String(), row.Protocol, row.DestinationPort}
		owner := owners[key.source]
		if owner == "" || observation.Source != dpiSourceInterface(owner) {
			continue
		}
		label := strings.ToLower(observation.Flow.Application)
		if !dpiRouteLabel.MatchString(label) {
			continue
		}
		expires := observation.Last.Add(dpiRouteTTL).Truncate(time.Second)
		if !expires.After(now) {
			continue
		}
		hint := dpiRouteHint{label: label, owner: owner, expires: expires, ambiguous: label == "unknown"}
		// Preserve the verified kernel identity only for in-memory policy replay.
		observation.Flow.ConntrackID = row.ConntrackID
		samples = append(samples, dpiSample{key, hint, observation})
	}
	return samples
}

// Absolute expiry also applies to a saved ruleset after rollback.
func (key dpiRouteKey) match(owner string, expires time.Time) dpiRouteMatch {
	return dpiRouteMatch{key.protocol, fmt.Sprintf("ip saddr %s ip daddr %s %s dport %d meta time < %q%s",
		key.source, key.destination, key.protocol, key.port, expires.Local().Format(time.DateTime), dpiSourceGuard(owner))}
}
