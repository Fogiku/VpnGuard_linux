package main

import (
	"fmt"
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

func configuredDPIRules() bool {
	rtMu.Lock()
	defer rtMu.Unlock()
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

// Only confirmed, active original WG flows can inform subsequent connections.
// A conflicting label for the same endpoint suppresses the hint until expiry.
func updateDPIRouteHints(rows []flowRow, labels map[dpiRowKey]dpiObservation, owners map[string]string, usable bool, now time.Time) bool {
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
	for key, hint := range dpiRoutes.hints {
		if !hint.expires.After(now) {
			delete(dpiRoutes.hints, key)
		}
	}
	changed := false
	for _, row := range rows {
		if row.ConntrackID == nil || row.Zone != 0 || row.SeenReply == nil || !*row.SeenReply ||
			(row.Protocol != "tcp" && row.Protocol != "udp") || row.DestinationPort < 1 || row.DestinationPort > 65535 {
			continue
		}
		observation, ok := labels[dpiKey(row)]
		if !ok || observation.Source != wgMod.iface() || observation.Last.After(now) ||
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
		if owner == "" {
			continue
		}
		label := strings.ToLower(observation.Flow.Application)
		if !dpiRouteLabel.MatchString(label) {
			continue
		}
		expires := observation.Last.Add(dpiRouteTTL).Truncate(time.Second)
		old, exists := dpiRoutes.hints[key]
		if !exists && len(dpiRoutes.hints) >= 128 {
			continue
		}
		hint := dpiRouteHint{label: label, owner: owner, expires: expires, ambiguous: label == "unknown"}
		if exists && old.owner == owner && (old.ambiguous || old.label != label) {
			hint.ambiguous = true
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
	owners := map[string]string{}
	for publicKey, ip := range wgMod.peerAddresses() {
		owners[ip] = publicKey
	}
	m.mu.Lock()
	_, continuity := m.events.dpiBoundary()
	usable := dpiRoutingEnabled() && continuity == nil && !m.truncated && !m.at.IsZero()
	labels := m.snapshotLabels()
	changed := updateDPIRouteHints(m.rows, labels, owners, usable, time.Now())
	m.mu.Unlock()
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
			// Absolute expiry also applies to a saved ruleset after rollback.
			conditions = append(conditions, dpiRouteMatch{key.protocol, fmt.Sprintf("ip saddr %s ip daddr %s %s dport %d meta time < %q",
				key.source, key.destination, key.protocol, key.port, hint.expires.Local().Format(time.DateTime))})
		}
	}
	slices.SortFunc(conditions, func(a, b dpiRouteMatch) int { return strings.Compare(a.expression, b.expression) })
	return conditions
}
