package main

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Runtime only. A prediction never enters the nDPI evidence store. Each
// generation votes once, without extending its deadline on another capture.
type mlWindow struct {
	service string
	class   mlClass
	name    string
	votes   []mlProof
	veto    int64
}

func (w mlWindow) until() int64 {
	if len(w.votes) < mlConfirmations || w.veto != 0 {
		return 0
	}
	return w.votes[0].at
}

func (w *mlWindow) vote(id string, expires int64) {
	if len(w.votes) >= mlConfirmations {
		return
	}
	for _, v := range w.votes {
		if v.generation == id {
			return
		}
	}
	w.votes = append(w.votes, mlProof{id, expires})
	slices.SortFunc(w.votes, func(a, b mlProof) int { return int(a.at - b.at) })
}

func (l *serviceLearning) clearML() {
	l.Lock()
	changed := len(l.ml) > 0
	l.ml = nil
	l.Unlock()
	if changed {
		applySoonWithHistory("очищены оценки ML", false)
	}
}

func mlScope(m Routes, zones []IngressZone, k dpiRouteKey, owner string) string {
	return serviceHash(k.source, owner, lanProfile(m, zones, k.source), k.protocol)
}

// Ambiguous application mappings must be resolved by the operator.
func mlService(m Routes, zones []IngressZone, k dpiRouteKey, label string) string {
	if label == "" {
		return ""
	}
	profile := lanProfile(m, zones, k.source)
	// An ML prediction must never turn a default deny into an allow.
	for _, r := range m.Overrides[k.source] {
		if r.Last && !r.Disabled && r.Exit == "block" {
			return ""
		}
	}
	for _, p := range m.Profiles {
		if p.ID != profile {
			continue
		}
		for _, r := range p.Rules {
			if r.Last && !r.Disabled && r.Exit == "block" {
				return ""
			}
		}
	}
	id := ""
	for name, s := range learningRules(m, profile, k.source) {
		if s.RouteML && s.LearnDPI == label && serviceAllowsPort(s, k) {
			if id != "" {
				return ""
			}
			id = name
		}
	}
	return id
}

type mlLease struct {
	service string
	until   int64
}

func (l *serviceLearning) mlLeases() map[dpiRouteKey]mlLease {
	live := map[dpiRouteKey]mlLease{}
	for k, w := range l.ml {
		if until := w.until(); until > 0 {
			live[k] = mlLease{w.service, until}
		}
	}
	return live
}

func (l *serviceLearning) updateML(m Routes, zones []IngressZone, owners map[string]string, samples []dpiSample, hints map[dpiRouteKey]dpiRouteHint, view *behaviorView, usable bool, now time.Time) bool {
	enabled := false
	if usable && view != nil && behaviorReady() {
		for _, s := range m.Services {
			if s.RouteML {
				enabled = true
				break
			}
		}
	}
	var names map[dpiRouteKey]serviceDNSName
	if enabled {
		names = routingDNS.serviceDNSNames(hints, now)
	}
	l.Lock()
	defer l.Unlock()
	before := l.mlLeases()
	if !enabled || l.dir != DataDir {
		l.ml = nil
		return len(before) > 0
	}
	if l.ml == nil {
		l.ml = map[dpiRouteKey]mlWindow{}
	}
	catalog := currentCatalog()
	nowSec := now.Unix()
	for k, w := range l.ml {
		if w.veto > nowSec {
			continue
		}
		w.votes = slices.DeleteFunc(w.votes, func(v mlProof) bool { return v.at <= nowSec })
		h, ok := hints[k]
		if len(w.votes) == 0 || !ok || h.owner == "" || h.owner != owners[k.source] || !h.expires.After(now) ||
			w.class.scope != mlScope(m, zones, k, h.owner) || view.validated[w.class] < mlConfirmations ||
			w.service != mlService(m, zones, k, w.class.label) || w.name != names[k].name {
			delete(l.ml, k)
		} else {
			l.ml[k] = w
		}
	}
	// Include weaker competing guesses even if they arrive first.
	labels := map[dpiRouteKey]string{}
	for _, s := range samples {
		guess := view.predictions[s.observation.generation]
		if guess == "" {
			continue
		}
		if old, ok := labels[s.key]; ok && old != guess {
			labels[s.key] = ""
		} else {
			labels[s.key] = guess
		}
	}
	for _, s := range samples {
		k, o := s.key, s.observation
		h, ok := hints[k]
		if !ok || h.owner != s.hint.owner || h.owner != owners[k.source] || !s.hint.expires.After(now) {
			continue
		}
		w, exists := l.ml[k]
		if w.veto > nowSec || !exists && len(l.ml) >= serviceHistoryLimit {
			continue
		}
		ip, err := netip.ParseAddr(k.destination)
		if err != nil || !safeApplicationIPv4(ip) || k.port == 53 {
			continue
		}
		c, strong := view.strong[o.generation]
		n, dns := names[k]
		known := catalog.custom.service(n.name)
		if known == "" {
			known = builtinFlowRules.service(n.name)
		}
		// A specific protocol, inconsistent classifier or shared DNS address
		// vetoes the entire endpoint, regardless of iteration order.
		generic := genericBehaviorLabel(s.hint.label)
		guess := view.predictions[o.generation]
		conflict := guess != "" && (labels[k] != guess || exists && guess != w.class.label)
		dnsConflict := dns && (n.name == "" || known != "" && known != guess)
		_, manual := view.manual[o.generation]
		contextConflict := view.context[o.generation].conflict || o.handshakeApp != "" && !strings.EqualFold(o.handshakeApp, guess)
		if conflict || dnsConflict || contextConflict || manual || !generic || !genericBehaviorLabel(h.label) || view.previous[o.generation] != "" {
			l.ml[k] = mlWindow{veto: now.Add(dpiRouteTTL).Unix()}
			continue
		}
		if !strong || o.generation == "" || o.features == nil || !o.features.Valid() || guess != c.label || view.validated[c] < mlConfirmations ||
			c.scope != mlScope(m, zones, k, h.owner) {
			continue
		}
		// A conflicting confirmed service for this exact endpoint is a
		// veto only. History alone can never authorize a prediction.
		scope := serviceHash(h.owner, lanProfile(m, zones, k.source))
		if l.mlHistoryConflict(k, scope, c.label, now) {
			l.ml[k] = mlWindow{veto: now.Add(dpiRouteTTL).Unix()}
			continue
		}
		id := mlService(m, zones, k, c.label)
		if id == "" {
			continue
		}
		if !exists {
			w = mlWindow{service: id, class: c, name: n.name}
		}
		if w.class != c || w.service != id {
			continue
		}
		w.vote(serviceHash(o.generation), s.hint.expires.Unix())
		l.ml[k] = w
	}
	return !maps.Equal(before, l.mlLeases())
}

func (l *serviceLearning) mlHistoryConflict(k dpiRouteKey, scope, label string, now time.Time) bool {
	for e, r := range l.rows {
		if e.Client == k.source && e.IP == k.destination && e.Protocol == k.protocol && e.Port == k.port && e.Scope == scope && e.App != label && l.confirmed(r, now) {
			return true
		}
	}
	return false
}

func (l *serviceLearning) mlMatches(m Routes, zones []IngressZone, owners map[string]string, now time.Time) map[string][]dpiRouteMatch {
	if !behaviorReady() || !dpiRoutingEnabled() {
		return nil
	}
	l.Lock()
	defer l.Unlock()
	if l.dir != DataDir || len(l.ml) == 0 {
		return nil
	}
	out := map[string][]dpiRouteMatch{}
	for k, w := range l.ml {
		owner := owners[k.source]
		if w.until() <= now.Unix() || owner == "" || w.class.scope != mlScope(m, zones, k, owner) || w.service != mlService(m, zones, k, w.class.label) {
			continue
		}
		out[w.service] = append(out[w.service], k.match(owner, time.Unix(w.until(), 0)))
	}
	for _, matches := range out {
		slices.SortFunc(matches, func(a, b dpiRouteMatch) int { return strings.Compare(a.expression, b.expression) })
	}
	return out
}

func genericBehaviorLabel(label string) bool {
	switch strings.ToLower(label) {
	case "unknown", "tls", "quic", "http", "https":
		return true
	}
	return false
}

// Caller holds the learning lock. Never expose generation IDs or allow
// speculative addresses to be promoted through the nDPI history controls.
type mlReportRow struct {
	App      string `json:"app"`
	Client   string `json:"client"`
	IP       string `json:"ip"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Count    int    `json:"count"`
	Until    int64  `json:"until,omitempty"`
}

func (l *serviceLearning) mlReport(id string, s routeService, now time.Time) []mlReportRow {
	rows := []mlReportRow{}
	if !s.RouteML || !behaviorReady() || !dpiRoutingEnabled() {
		return rows
	}
	for k, w := range l.ml {
		if w.service != id || w.class.label != s.LearnDPI || !serviceAllowsPort(s, k) {
			continue
		}
		count := 0
		for _, v := range w.votes {
			if v.at > now.Unix() {
				count++
			}
		}
		if count == 0 {
			continue
		}
		row := mlReportRow{App: w.class.label, Client: k.source, IP: k.destination, Protocol: k.protocol, Port: k.port, Count: count}
		if count == mlConfirmations {
			row.Until = w.until()
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b mlReportRow) int {
		return strings.Compare(a.Client+"/"+a.IP+"/"+a.Protocol, b.Client+"/"+b.IP+"/"+b.Protocol)
	})
	return rows
}
