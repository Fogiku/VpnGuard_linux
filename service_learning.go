package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	serviceLearningFile = "service-learning.json"
	serviceHistoryLimit = 256
	serviceRetention    = 7 * 24 * time.Hour
)

// This small reverse index is independent of the application's DNS routing
// cache. Only complete A answers sent to this peer can supply a candidate name.
type serviceDNSName struct {
	name      string // empty while shared
	at, until time.Time
}

func (p *dnsPeerStats) observeServiceDNS(name string, ips map[string]time.Time, now time.Time) (shared []string) {
	if p.learnDNS == nil {
		p.learnDNS = map[string]serviceDNSName{}
	}
	for ip, until := range ips {
		if !until.After(now) {
			continue
		}
		old, found := p.learnDNS[ip]
		if !found && len(p.learnDNS) >= 128 {
			maps.DeleteFunc(p.learnDNS, func(_ string, n serviceDNSName) bool { return !n.until.After(now) })
			if len(p.learnDNS) >= 128 {
				continue
			}
		}
		n := serviceDNSName{name, now, until}
		if old.until.After(now) {
			if old.name != name {
				if old.name != "" {
					shared = append(shared, ip)
				}
				n.name = ""
			}
			if old.until.After(until) && n.name == "" {
				n.until = old.until
			}
			if old.name == name {
				n.at = old.at
			}
		}
		p.learnDNS[ip] = n
	}
	return shared
}

// Called after releasing the DNS mutex. Withdraw a newly ambiguous match
// without waiting for the next nDPI capture. History is pruned on the tick.
func (l *serviceLearning) revokeShared(client string, ips []string) {
	l.Lock()
	defer l.Unlock()
	before := len(l.live) + len(l.ml)
	maps.DeleteFunc(l.ml, func(k dpiRouteKey, w mlWindow) bool { return k.source == client && slices.Contains(ips, k.destination) })
	for key := range l.live {
		if key.Client == client && slices.Contains(ips, key.IP) {
			delete(l.live, key)
			delete(l.rows, key)
			l.dirty = true
		}
	}
	if len(l.live)+len(l.ml) != before {
		applySoonWithHistory("общий IPv4 приложения nDPI", false)
	}
}

func (e *dnsEngine) serviceDNSNames(hints map[dpiRouteKey]dpiRouteHint, now time.Time) map[dpiRouteKey]serviceDNSName {
	if e == nil || !cfgBool("dns.enabled", true) {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[dpiRouteKey]serviceDNSName)
	for key, h := range hints {
		kind := "WG"
		if strings.HasPrefix(h.owner, "lan:") {
			kind = "LAN"
		}
		if p := e.peers[dnsPeerKey{kind, key.source}]; p != nil {
			if n := p.learnDNS[key.destination]; n.until.After(now) {
				out[key] = n
			}
		}
	}
	return out
}

func serviceAllowsPort(s routeService, key dpiRouteKey) bool {
	if len(s.Ports) == 0 {
		return true
	}
	for _, spec := range s.Ports {
		proto, ports, _ := strings.Cut(spec, ":")
		if proto != key.protocol {
			continue
		}
		first, last, ranged := strings.Cut(ports, "-")
		lo, _ := strconv.Atoi(first)
		hi := lo
		if ranged {
			hi, _ = strconv.Atoi(last)
		}
		if key.port >= lo && key.port <= hi {
			return true
		}
	}
	return false
}

// Only learn for the client's own enabled personal and profile rules.
// Policy order and exit selection remain the route compiler's responsibility.
func learningRules(m Routes, profile, client string) map[string]routeService {
	out := map[string]routeService{}
	add := func(rules []Rule) {
		for _, r := range rules {
			if id, ok := serviceID(r); ok && !r.Disabled && m.Services[id].LearnDPI != "" {
				out[id] = m.Services[id]
			}
		}
	}
	add(m.Overrides[client])
	for _, p := range m.Profiles {
		if p.ID == profile {
			add(p.Rules)
			break
		}
	}
	return out
}

type serviceEndpoint struct {
	Service  string `json:"service"`
	App      string `json:"app"`
	Client   string `json:"client"`
	IP       string `json:"ip"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Scope    string `json:"scope"`
}

type serviceEvidence struct {
	serviceEndpoint
	Domain     string `json:"domain,omitempty"`
	Last       int64  `json:"last"`
	Generation string `json:"generation"`
	Previous   int64  `json:"previous,omitempty"`
}

func serviceHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", sum[:16])
}

type serviceLearning struct {
	ml map[dpiRouteKey]mlWindow
	sync.Mutex
	dir  string
	rows map[serviceEndpoint]serviceEvidence
	// Ephemeral. Only verified packet evidence can supply a live match.
	live   map[serviceEndpoint]time.Time
	dirty  bool
	failed bool
}

var learnedServices serviceLearning

func (l *serviceLearning) load(now time.Time) {
	if l.dir != DataDir || l.rows == nil {
		l.ml = nil
		l.dir, l.rows, l.live, l.dirty, l.failed = DataDir, map[serviceEndpoint]serviceEvidence{}, nil, false, false
		var rows []serviceEvidence
		if loadJSON(serviceLearningFile, &rows) && len(rows) <= serviceHistoryLimit {
			for _, r := range rows {
				if r.Generation != "" && r.Previous <= r.Last && r.Last <= now.Unix() {
					l.rows[r.serviceEndpoint] = r
				}
			}
		}
	}
	for key, r := range l.rows {
		if r.Last <= now.Add(-serviceRetention).Unix() {
			delete(l.rows, key)
			delete(l.live, key)
			l.dirty = true
		}
	}
}

func (l *serviceLearning) save() error {
	if !l.dirty {
		return nil
	}
	rows := make([]serviceEvidence, 0, len(l.rows))
	for _, r := range l.rows {
		rows = append(rows, r)
	}
	err := saveJSON(serviceLearningFile, rows)
	if err != nil && !l.failed {
		Log("WARN", "Не удалось сохранить наблюдения nDPI: %v", err)
	}
	l.dirty, l.failed = err != nil, err != nil
	return err
}

// Even with learning disabled, expire local history on the normal flow tick.
func (l *serviceLearning) idle(now time.Time) {
	l.Lock()
	defer l.Unlock()
	l.load(now)
	l.live = nil
	l.ml = nil
	_ = l.save()
}

func (l *serviceLearning) forget(id string) error {
	l.Lock()
	defer l.Unlock()
	l.load(time.Now())
	maps.DeleteFunc(l.ml, func(_ dpiRouteKey, w mlWindow) bool { return w.service == id })
	for key := range l.rows {
		if key.Service == id {
			delete(l.rows, key)
			delete(l.live, key)
			l.dirty = true
		}
	}
	return l.save()
}

func (l *serviceLearning) observe(key serviceEndpoint, host string, observation dpiObservation) {
	r, exists := l.rows[key]
	when := observation.Last.Unix()
	if exists && r.Last > when {
		return
	}
	if !exists && len(l.rows) >= serviceHistoryLimit {
		var oldest serviceEndpoint
		for k, v := range l.rows {
			if oldest.Service == "" || v.Last < l.rows[oldest].Last {
				oldest = k
			}
		}
		if l.rows[oldest].Last >= when {
			return
		}
		delete(l.rows, oldest)
	}
	generation := serviceHash(observation.generation)
	if r.Domain != host {
		r = serviceEvidence{}
	}
	if generation != r.Generation {
		r.Previous = r.Last
	}
	r.serviceEndpoint, r.Generation, r.Last, r.Domain = key, generation, when, host
	old := l.rows[key]
	l.rows[key] = r
	// Persist first sightings, confirmations and new generations at once.
	// Re-sampling the same connection only refreshes its in-memory timestamp.
	if old.Generation != generation || old.Domain != host || old.Previous != r.Previous {
		l.dirty = true
	}
}

// A different address can corroborate an exact DNS name only in the same
// client, application, profile, protocol and port scope. Both addresses
// still require their own fresh matching nDPI observations for routing.
func (l *serviceLearning) confirmed(r serviceEvidence, now time.Time) bool {
	if r.Previous != 0 && r.Previous > now.Add(-serviceRetention).Unix() {
		return true
	}
	if r.Domain == "" {
		return false
	}
	for k, other := range l.rows {
		k.IP = r.IP
		if k == r.serviceEndpoint && other.Domain == r.Domain && other.Generation != r.Generation {
			return true
		}
	}
	return false
}

func (l *serviceLearning) update(m Routes, zones []IngressZone, samples []dpiSample, hints map[dpiRouteKey]dpiRouteHint, now time.Time) bool {
	names := routingDNS.serviceDNSNames(hints, now)
	catalog := currentCatalog()
	// Process a batch in observation order. Several connections to a new
	// endpoint often occur in a single capture.
	slices.SortFunc(samples, func(a, b dpiSample) int { return a.observation.Last.Compare(b.observation.Last) })
	batch := make(map[dpiRouteKey][]dpiSample)
	for _, s := range samples {
		batch[s.key] = append(batch[s.key], s)
	}
	l.Lock()
	defer l.Unlock()
	l.load(now)
	before := l.live
	l.live = make(map[serviceEndpoint]time.Time)
	for k, h := range hints {
		ip, err := netip.ParseAddr(k.destination)
		if err != nil || !safeApplicationIPv4(ip) || !h.expires.After(now) {
			continue
		}
		profile := lanProfile(m, zones, k.source)
		scope := serviceHash(h.owner, profile)
		app := dpiServiceName(h.label)
		// Unknown and transport-only labels revoke live matches. They
		// neither erase prior observations nor corroborate them.
		if app == "" {
			continue
		}
		n, dns := names[k]
		known := catalog.custom.service(n.name)
		if known == "" {
			known = builtinFlowRules.service(n.name)
		}
		conflict := h.ambiguous || dns && (n.name == "" || known != "" && known != app)
		for id, s := range learningRules(m, profile, k.source) {
			if !serviceAllowsPort(s, k) {
				continue
			}
			key := serviceEndpoint{id, s.LearnDPI, k.source, k.destination, k.protocol, k.port, scope}
			r, exists := l.rows[key]
			if conflict || s.LearnDPI != app || exists && dns && r.Domain != "" && n.name != r.Domain {
				if exists {
					delete(l.rows, key)
					l.dirty = true
				}
				continue
			}
			direct := false
			for _, sample := range batch[k] {
				o := sample.observation
				if o.generation == "" || sample.hint.owner != h.owner || sample.hint.label != h.label {
					continue
				}
				host := ""
				if dns && !n.at.After(o.First) && len(n.name) <= 253 && reDomain.MatchString(n.name) {
					host = n.name
				}
				if sample.hint.expires.Equal(h.expires) && !sample.hint.ambiguous {
					direct = true
				}
				l.observe(key, host, o)
			}
			// Single-observation mode must see the label in this session.
			// A saved timestamp alone cannot activate it.
			if s.CorrectFallback && !direct && !before[key].Equal(h.expires) {
				continue
			}
			if row, ok := l.rows[key]; ok && row.Last+int64(dpiRouteTTL/time.Second) == h.expires.Unix() {
				l.live[key] = h.expires
			}
		}
	}
	// Resolve domain corroboration after processing all addresses, including
	// those from the same capture. Map iteration order must not affect policy.
	for key := range l.live {
		if row, ok := l.rows[key]; !ok || !m.Services[key.Service].CorrectFallback && !l.confirmed(row, now) {
			delete(l.live, key)
		}
	}
	_ = l.save()
	return !maps.Equal(before, l.live)
}

// Never compile expressions from the history file. A live entry can only
// originate in update(), with a verified connection and a bounded expiry.
func (l *serviceLearning) matches(id string, m Routes, zones []IngressZone, owners map[string]string, now time.Time) []dpiRouteMatch {
	l.Lock()
	defer l.Unlock()
	var out []dpiRouteMatch
	if l.dir != DataDir {
		return nil
	}
	s := m.Services[id]
	for e, expires := range l.live {
		if e.Service != id || e.App != s.LearnDPI || !expires.After(now) {
			continue
		}
		owner := owners[e.Client]
		if owner == "" || e.Scope != serviceHash(owner, lanProfile(m, zones, e.Client)) {
			continue
		}
		key := dpiRouteKey{e.Client, e.IP, e.Protocol, e.Port}
		if serviceAllowsPort(s, key) && (s.CorrectFallback || l.confirmed(l.rows[e], now)) {
			out = append(out, key.match(owner, expires))
		}
	}
	slices.SortFunc(out, func(a, b dpiRouteMatch) int { return strings.Compare(a.expression, b.expression) })
	return out
}

type serviceObservation struct {
	App       string `json:"app"`
	Client    string `json:"client"`
	IP        string `json:"ip"`
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	Domain    string `json:"domain,omitempty"`
	Last      int64  `json:"last"`
	Confirmed bool   `json:"confirmed"`
	Until     int64  `json:"until,omitempty"`
}

func (l *serviceLearning) report(id string, s routeService, now time.Time) any {
	l.Lock()
	defer l.Unlock()
	l.load(now)
	rows := []serviceObservation{}
	enabled := dpiRoutingEnabled()
	for k, r := range l.rows {
		if k.Service != id {
			continue
		}
		row := serviceObservation{r.App, r.Client, r.IP, r.Protocol, r.Port, r.Domain, r.Last, l.confirmed(r, now), 0}
		if until := l.live[k]; enabled && s.LearnDPI == k.App && until.After(now) {
			row.Until = until.Unix()
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b serviceObservation) int { return int(b.Last - a.Last) })
	return map[string]any{"rows": rows, "saveFailed": l.failed, "mlRows": l.mlReport(id, s, now)}
}

// Display-only inference. A new IPv4 may be suggested for a known exact
// hostname, but this map never enters the evidence store or route compiler.
type learnedDomain struct {
	client, host, protocol string
	port                   int
}

func (l *serviceLearning) flowGuesses(rows []flowRow, indices []int, at, now time.Time) map[dpiRouteKey]string {
	if len(indices) == 0 || routingDNS == nil || !dpiRoutingEnabled() || !cfgBool("dns.enabled", true) || at.IsZero() || now.Sub(at) >= dpiRouteTTL {
		return nil
	}
	rtMu.Lock()
	m := rt
	rtMu.Unlock()
	if !hasServiceLearning(m) {
		return nil
	}
	zones, _ := configuredIngress()
	owners := dpiSourceOwners(m, zones, wgMod.Clients(), now)
	known := map[learnedDomain]string{}
	l.Lock()
	l.load(now)
	for k, r := range l.rows {
		owner := owners[k.Client]
		if owner == "" || r.Domain == "" || !l.confirmed(r, now) {
			continue
		}
		profile := lanProfile(m, zones, k.Client)
		s := learningRules(m, profile, k.Client)[k.Service]
		if k.App != s.LearnDPI || k.Scope != serviceHash(owner, profile) || !serviceAllowsPort(s, dpiRouteKey{protocol: k.Protocol, port: k.Port}) {
			continue
		}
		d := learnedDomain{k.Client, r.Domain, k.Protocol, k.Port}
		if previous, exists := known[d]; exists && previous != k.App {
			known[d] = ""
		} else {
			known[d] = k.App
		}
	}
	l.Unlock()
	if len(known) == 0 {
		return nil
	}
	endpoints := map[dpiRouteKey]dpiRouteHint{}
	for _, i := range indices {
		r := rows[i]
		ip, err := netip.ParseAddr(r.Destination)
		if err != nil || !safeApplicationIPv4(ip) || owners[r.Source] == "" || r.Zone != 0 || r.ConntrackID == nil || r.SeenReply == nil || !*r.SeenReply {
			continue
		}
		endpoints[dpiRouteKey{r.Source, r.Destination, r.Protocol, r.DestinationPort}] = dpiRouteHint{owner: owners[r.Source]}
	}
	out := map[dpiRouteKey]string{}
	for k, n := range routingDNS.serviceDNSNames(endpoints, now) {
		if n.name != "" && !n.at.After(at) {
			out[k] = known[learnedDomain{k.source, n.name, k.protocol, k.port}]
		}
	}
	return out
}
