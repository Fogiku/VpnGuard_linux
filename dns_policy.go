package main

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Shared resolver answers and per-peer secure resolver answers have separate
// lifetimes. A private entry is only consumed by a rule scoped to its source.
type peerDNSContext struct {
	ip, iface, owner string
	resolver         secureResolver
}
type peerDNSCache struct {
	context peerDNSContext
	entries map[string]dnsEntry
}
type dnsQueryKey struct {
	name       string
	generation uint64
}

func (e *dnsEngine) changeResolverLocked() {
	e.entries = map[string]dnsEntry{}
	e.coverage = nil
	e.flowNames = nil
	e.lastError = ""
	e.private = nil
	e.retry = map[string]time.Time{}
	e.generation++
}

// Never displace an address that a client may still be using. If a positive
// reply cannot fit in full, reject it before the client sees it.
func (e *dnsEngine) storeLocked(entries map[string]dnsEntry, limit int, name string, entry dnsEntry) bool {
	now := entry.Seen
	for ip, expiry := range entries[name].Addresses {
		if expiry.After(now) && expiry.After(entry.Addresses[ip]) {
			entry.Addresses[ip] = expiry
		}
	}
	if len(entry.Addresses) > 64 {
		return e.fullLocked()
	}
	if _, ok := entries[name]; !ok && len(entries) >= limit {
		victim := ""
		for key, candidate := range entries {
			live := false
			for _, expiry := range candidate.Addresses {
				if expiry.After(now) {
					live = true
					break
				}
			}
			if !live && (victim == "" || candidate.Seen.Before(entries[victim].Seen)) {
				victim = key
			}
		}
		if victim == "" {
			return e.fullLocked()
		}
		delete(entries, victim)
	}
	entries[name] = entry
	return true
}

var errDNSCapacity = errors.New("ответ не выдан. Лимит адресов DNS исчерпан, действующие записи сохранены")

func (e *dnsEngine) fullLocked() bool {
	e.capacityFailures++
	e.lastError = errDNSCapacity.Error()
	return false
}

// Build the index outside the DNS mutex. Raw rules use the shared
// resolver, but only constrain the profile or device they belong to.
type rawDNSScopes map[string]map[string]bool

func indexRawDNS(m Routes) rawDNSScopes {
	scopes := rawDNSScopes{}
	add := func(scope string, rules []Rule) {
		for _, r := range rules {
			if _, service := serviceID(r); service || r.Disabled || r.Last {
				continue
			}
			for _, name := range matchTokens(matchText(r)) {
				name = strings.ToLower(name)
				if !reDomain.MatchString(name) {
					continue
				}
				if scopes[name] == nil {
					scopes[name] = map[string]bool{}
				}
				scopes[name][scope] = true
			}
		}
	}
	for _, p := range m.Profiles {
		add("profile/"+p.ID, p.Rules)
	}
	for ip, rules := range m.Overrides {
		add("device/"+ip, rules)
	}
	return scopes
}

func (e *dnsEngine) peerBlockedLocked(ctx peerDNSContext, host string) bool {
	m := e.serviceModel
	if e.applicationNames[host] || len(m.Profiles) == 0 {
		return e.sharedOnlyLocked(host)
	}
	for root := range e.tracked {
		if !dnsMatches(host, root) {
			continue
		}
		scope := e.rawScopes[root]
		if scope == nil || scope["device/"+ctx.ip] || scope["profile/"+lanProfile(m, e.serviceZones, ctx.ip)] {
			return true
		}
	}
	return false
}

// A match in a different profile does not make this client's answer public.
func (e *dnsEngine) privateServiceLocked(ctx peerDNSContext, host string) bool {
	if !e.serviceNames.matches(host) || len(e.serviceModel.Profiles) == 0 {
		return false
	}
	m := e.serviceModel
	check := func(rules []Rule) bool {
		for _, r := range rules {
			id, ok := serviceID(r)
			if ok && !r.Disabled && slices.ContainsFunc(m.Services[id].Domains, func(d string) bool { return d == "full:"+host || dnsMatches(host, d) }) {
				return true
			}
		}
		return false
	}
	if check(m.Overrides[ctx.ip]) {
		return true
	}
	id := lanProfile(m, e.serviceZones, ctx.ip)
	for _, p := range m.Profiles {
		if p.ID == id {
			return check(p.Rules)
		}
	}
	return false
}

func (e *dnsEngine) learnPrivate(ctx peerDNSContext, host string, entry dnsEntry, generation uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation != e.generation || !e.privateServiceLocked(ctx, host) {
		return false
	}
	if e.private == nil {
		e.private = map[string]*peerDNSCache{}
	}
	cache := e.private[ctx.ip]
	// This request was admitted under the current generation. A different
	// resolver or a replacement WireGuard peer starts with an empty cache.
	if cache == nil || cache.context != ctx {
		if cache == nil && len(e.private) >= dnsPeerLimit {
			return e.fullLocked()
		}
		cache = &peerDNSCache{context: ctx, entries: map[string]dnsEntry{}}
	}
	if !e.storeLocked(cache.entries, 64, host, entry) {
		return false
	}
	e.private[ctx.ip] = cache
	return true
}

type resolvedServices map[string][]string
type serviceSnapshot struct {
	shared  resolvedServices
	private map[string]resolvedServices
}

func (s serviceSnapshot) addresses(peer, id string) []string {
	if scoped, ok := s.private[peer]; ok {
		return scoped[id]
	}
	return s.shared[id]
}

type dnsRecord struct {
	host      string
	addresses map[string]time.Time
}

func snapshotDNSRecords(entries map[string]dnsEntry) []dnsRecord {
	records := make([]dnsRecord, 0, len(entries))
	for host, entry := range entries {
		if len(entry.Addresses) != 0 {
			records = append(records, dnsRecord{host, entry.Addresses})
		}
	}
	return records
}

// One suffix walk for each cached name. Address maps in published entries
// are immutable. Writers replace them, including on expiry.
func snapshotServices(m Routes, zones []IngressZone, peers []WgClient) serviceSnapshot {
	var result serviceSnapshot
	e := routingDNS
	if e == nil || len(m.Services) == 0 || !cfgBool("dns.enabled", true) {
		return result
	}
	index := map[string][]string{}
	includeExact := false
	for id := range m.ActiveServiceIDs() {
		svc := m.Services[id]
		for _, d := range svc.Domains {
			includeExact = includeExact || strings.HasPrefix(d, "full:")
			ids := index[d]
			if len(ids) == 0 || ids[len(ids)-1] != id {
				index[d] = append(ids, id)
			}
		}
	}
	if len(index) == 0 {
		return result
	}
	e.mu.Lock()
	now := e.now()
	shared := snapshotDNSRecords(e.entries)
	type scopedRecords struct {
		context peerDNSContext
		entries []dnsRecord
	}
	private := make([]scopedRecords, 0, len(e.private))
	for _, c := range e.private {
		private = append(private, scopedRecords{c.context, snapshotDNSRecords(c.entries)})
	}
	e.mu.Unlock()
	resolve := func(entries []dnsRecord) resolvedServices {
		out := resolvedServices{}
		for _, entry := range entries {
			visitDomains(entry.host, includeExact, func(k string) bool {
				for _, id := range index[k] {
					for ip, expiry := range entry.addresses {
						if expiry.After(now) {
							out[id] = append(out[id], ip)
						}
					}
				}
				return false
			})
		}
		return out
	}
	result.shared = resolve(shared)
	if len(private) == 0 {
		return result
	}
	result.private = map[string]resolvedServices{}
	settings, err := currentSecureDNS()
	if err != nil {
		return result
	}
	for _, c := range private {
		ip := c.context.ip
		if !c.context.validSource(zones, peers) {
			continue
		}
		resolver, ok := settings.Clients[ip]
		if c.context.iface != "" {
			chain := lanObjectChain(m, zones, lanPrefix(ip).Addr(), c.context.iface)
			var access, country string
			resolver, ok, access, country = chooseLANDNS(chain, resolver, ok)
			if access == "block" {
				continue
			}
			if country != "" {
				if !ok && settings.Default != nil {
					resolver, ok = *settings.Default, true
				}
				if !ok || !lanDNSCountry(resolver, country) {
					continue
				}
			}
		}
		if ok && resolver == c.context.resolver {
			result.private[ip] = resolve(c.entries)
		}
	}
	return result
}
func (ctx peerDNSContext) validSource(zones []IngressZone, peers []WgClient) bool {
	addr, err := netip.ParseAddr(ctx.ip)
	if err != nil || !addr.Is4() {
		return false
	}
	if ctx.iface != "" {
		return ingressZoneFor(zones, ctx.ip) == ctx.iface
	}
	return slices.ContainsFunc(peers, func(p WgClient) bool { return !p.Off && p.IP == ctx.ip && p.Pub == ctx.owner })
}

// Re-check ownership and the installed plan before answering a request
// during confirmation. No file or kernel mutation is permitted here.
func pendingDNSCovered() error {
	applyMu.Lock()
	defer applyMu.Unlock()
	c, err := readRouteChange(routePendingFile)
	if err != nil || c.Status != "awaiting_confirmation" || time.Now().Unix() >= c.Deadline || applied == "" {
		return errRoutePending
	}
	reg, err := resolveRouteRegistry(false)
	if err != nil {
		return err
	}
	plan := compileRoutes(reg)
	if plan.nft != applied || plan.ipFingerprint() != appliedIP {
		return errRoutePending
	}
	if liveKernel() {
		if err := checkLivePlan(plan); err != nil {
			return err
		}
		digest, _, err := kernelDigest(plan.nft)
		if err != nil || digest != appliedKernelDigest {
			return fmt.Errorf("правила DNS не подтверждены ядром")
		}
	}
	return nil
}

// Report service IDs only. Do not disclose private host names or addresses
// to unrelated views. Distinct scopes are never compared to each other.
func (s serviceSnapshot) overlaps() map[string]map[string][]string {
	result := map[string]map[string][]string{"common": s.shared.overlaps()}
	for ip, entries := range s.private {
		result[ip] = entries.overlaps()
	}
	return result
}
func (entries resolvedServices) overlaps() map[string][]string {
	owners := map[string][]string{}
	pairs := map[string]map[string]bool{}
	for id, ips := range entries {
		pairs[id] = map[string]bool{}
		for _, ip := range ips {
			row := owners[ip]
			if len(row) > 0 && row[len(row)-1] == id {
				continue
			}
			for _, other := range row {
				pairs[other][id] = true
				pairs[id][other] = true
			}
			owners[ip] = append(row, id)
		}
	}
	result := map[string][]string{}
	for id, other := range pairs {
		if len(other) > 0 {
			result[id] = slices.Sorted(maps.Keys(other))
		}
	}
	return result
}
