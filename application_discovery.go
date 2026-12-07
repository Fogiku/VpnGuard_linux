package main

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const applicationSignalsLimit = 64
const applicationSignalTTL = 2 * time.Minute

type applicationDNSKey struct {
	client string
	ip     netip.Addr
}
type applicationDNSProof struct {
	host  string
	until time.Time
}

// A name shared with another live answer for this client is ambiguous.
func (e *dnsEngine) applicationDNS(now time.Time) map[applicationDNSKey]applicationDNSProof {
	e.mu.Lock()
	defer e.mu.Unlock()
	proofs := make(map[applicationDNSKey]applicationDNSProof)
	for peer, stats := range e.peers {
		if ip, err := netip.ParseAddr(peer.IP); err != nil || !ip.Is4() {
			continue
		}
		for _, answer := range stats.answers {
			if len(answer.addresses) > 32 {
				continue
			}
			for address, expiry := range answer.addresses {
				ip, err := netip.ParseAddr(address)
				if err != nil || !safeApplicationIPv4(ip) || !now.Before(expiry) {
					continue
				}
				key := applicationDNSKey{peer.IP, ip}
				if previous, found := proofs[key]; found {
					if previous.host != answer.name {
						proofs[key] = applicationDNSProof{}
						continue
					}
					if previous.until.After(expiry) {
						continue
					}
				}
				proofs[key] = applicationDNSProof{answer.name, expiry}
			}
		}
	}
	return proofs
}

func observableApplication(host string) string {
	name := builtinFlowRules.service(host)
	if _, ok := flowServiceDomains[name]; ok {
		return name
	}
	return ""
}

type applicationSignalKey struct {
	client   string
	ip       netip.Addr
	protocol string
}
type applicationSignal struct {
	key   applicationSignalKey
	host  string
	name  string
	mark  uint32
	until time.Time
}

var applicationSignals struct {
	sync.Mutex
	rows map[applicationSignalKey]applicationSignal
}

func liveApplicationSignals(now time.Time) []applicationSignal {
	applicationSignals.Lock()
	defer applicationSignals.Unlock()
	result := make([]applicationSignal, 0, len(applicationSignals.rows))
	for key, signal := range applicationSignals.rows {
		if now.Before(signal.until) {
			result = append(result, signal)
		} else {
			delete(applicationSignals.rows, key)
		}
	}
	slices.SortFunc(result, func(a, b applicationSignal) int {
		return strings.Compare(a.host+a.key.ip.String()+a.key.client+a.key.protocol, b.host+b.key.ip.String()+b.key.client+b.key.protocol)
	})
	return result
}

// An unanswered flow is a scheduling hint. A separately authenticated
// comparison on the current exits is required before selecting a reserve.
func observeApplicationSignals(before, after []flowRow, complete bool, at time.Time, dns map[applicationDNSKey]applicationDNSProof, configured map[string]bool) {
	if !complete || len(dns) == 0 {
		return
	}
	eligible := func(r flowRow) bool {
		return r.Zone == 0 && r.ConntrackID != nil && r.SeenReply != nil && !*r.SeenReply &&
			r.DestinationPort == 443 && r.Mark>>16&255 != 0 && (r.Protocol == "tcp" || r.Protocol == "udp")
	}
	first := make(map[dpiRowKey]uint32)
	for _, row := range before {
		if eligible(row) {
			first[dpiKey(row)] = row.Mark >> 16 & 255
		}
	}
	applicationSignals.Lock()
	defer applicationSignals.Unlock()
	if applicationSignals.rows == nil {
		applicationSignals.rows = make(map[applicationSignalKey]applicationSignal)
	}
	for key, signal := range applicationSignals.rows {
		if !at.Before(signal.until) {
			delete(applicationSignals.rows, key)
		}
	}
	for _, row := range after {
		if !eligible(row) || first[dpiKey(row)] != row.Mark>>16&255 {
			continue
		}
		addr, err := netip.ParseAddr(row.Destination)
		if err != nil {
			continue
		}
		proof := dns[applicationDNSKey{row.Source, addr}]
		name := observableApplication(proof.host)
		if name == "" && configured[proof.host] {
			name = "registered"
		}
		if name == "" || !at.Before(proof.until) {
			continue
		}
		key := applicationSignalKey{row.Source, addr, row.Protocol}
		if _, exists := applicationSignals.rows[key]; !exists && len(applicationSignals.rows) >= applicationSignalsLimit {
			continue
		}
		expiry := at.Add(applicationSignalTTL)
		if proof.until.Before(expiry) {
			expiry = proof.until
		}
		applicationSignals.rows[key] = applicationSignal{key, proof.host, name, row.Mark >> 16 & 255, expiry}
	}
}

func (s applicationSignal) target() applicationTarget {
	transport := "https"
	if s.key.protocol == "udp" {
		transport = "quic"
	}
	return applicationTarget{ApplicationPolicy{URL: "https://" + s.host + "/", Transport: transport},
		s.host, netip.AddrPortFrom(s.key.ip, 443)}
}

func applicationTargetKey(name, primary, reserve string, target applicationTarget) string {
	key := applicationProbeKey(name, primary, reserve)
	if target.policy.IPv4 != "" && target.policy.Transport == "" {
		return key // Previous fixed-HTTPS observations remain readable.
	}
	sum := sha256.Sum256([]byte(target.host + "|" + target.addr.String() + "|" + target.policy.Transport))
	return fmt.Sprintf("%s/%x", key, sum[:8])
}

func globalApplicationDiscovery(g *GlobalEgressPolicy) bool {
	return g != nil && g.Mode == "adaptive" && g.AutoApps && len(g.Order) > 1
}
