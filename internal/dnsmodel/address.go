package dnsmodel

import (
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"strings"
	"time"
)

type Entry struct {
	Source    string
	Addresses map[string]time.Time
	Until     time.Time
	Seen      time.Time
}

func Name(name string) string        { return strings.ToLower(strings.TrimSuffix(name, ".")) }
func Matches(name, root string) bool { return name == root || strings.HasSuffix(name, "."+root) }

// Учитываем только A из answer и цепочку CNAME, начинающуюся с вопроса.
// Не используем glue/additional, неподтверждённые имена и адреса с TTL=0.
func Addresses(m dnsmessage.Message, now time.Time) (map[string]time.Time, time.Time) {
	addresses := map[string]time.Time{}
	until := now
	if m.Truncated || (m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError) || len(m.Questions) != 1 || m.Questions[0].Type != dnsmessage.TypeA {
		return addresses, until
	}
	name := Name(m.Questions[0].Name.String())
	pathTTL := uint32(3600)
	visited := map[string]bool{}
	// NXDOMAIN can carry a CNAME, but never establishes an address.
	for hop := 0; m.RCode == dnsmessage.RCodeSuccess && hop < 16; hop++ {
		if visited[name] {
			break
		}
		visited[name] = true
		var next string
		nextTTL := pathTTL
		for _, r := range m.Answers {
			if r.Header.Class != dnsmessage.ClassINET || Name(r.Header.Name.String()) != name {
				continue
			}
			switch body := r.Body.(type) {
			case *dnsmessage.CNAMEResource:
				next = Name(body.CNAME.String())
				nextTTL = min(nextTTL, r.Header.TTL)
			case *dnsmessage.AResource:
				ttl := min(pathTTL, r.Header.TTL)
				if ttl == 0 || len(addresses) > 64 {
					continue
				}
				ip := net.IP(body.A[:])
				if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
					continue
				}
				expiry := now.Add(time.Duration(ttl) * time.Second)
				key := ip.String()
				if old, ok := addresses[key]; !ok || expiry.Before(old) {
					addresses[key] = expiry
				}
			}
		}
		if next == "" {
			break
		}
		name, pathTTL = next, nextTTL
	}
	for _, expiry := range addresses {
		if until.Equal(now) || expiry.Before(until) {
			until = expiry
		}
	}
	if len(addresses) == 0 {
		for _, r := range m.Authorities {
			if soa, ok := r.Body.(*dnsmessage.SOAResource); ok && r.Header.Class == dnsmessage.ClassINET {
				zone := Name(r.Header.Name.String())
				if zone != "" && !Matches(Name(m.Questions[0].Name.String()), zone) {
					continue
				}
				ttl := min(r.Header.TTL, soa.MinTTL, uint32(60))
				expiry := now.Add(time.Duration(ttl) * time.Second)
				if until.Equal(now) || expiry.Before(until) {
					until = expiry
				}
			}
		}
	}
	return addresses, until
}
