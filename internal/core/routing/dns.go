package routing

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
)

// Answer is an observation supplied by an authenticated DNS producer, not
// a query or a global address-to-name mapping. Times are UTC Unix seconds.
type Answer struct {
	Member                Member
	Scope, Producer, Name string
	Generation            uint64
	Address               netip.Addr
	Observed, Expires     int64
}

type dnsKey struct {
	member  Member
	address netip.Addr
}

type dnsIndex map[dnsKey][]Answer

// Require ASCII labels (international names must arrive as A-labels).
// A rule for example.org includes a.example.org but not badexample.org.
func domainName(name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) == 0 || len(name) > 253 {
		return "", ErrInvalid
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalid
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrInvalid
			}
		}
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", ErrInvalid
	}
	return strings.ToLower(name), nil
}
func below(name, domain string) bool { return name == domain || strings.HasSuffix(name, "."+domain) }

func indexAnswers(c *Candidate) (dnsIndex, error) {
	if len(c.Answers) == 0 {
		return nil, nil
	}
	if len(c.Answers) > 4096 {
		return nil, ErrInvalid
	}
	c.Answers = slices.Clone(c.Answers)
	for i := range c.Answers {
		a := &c.Answers[i]
		if a.Scope != c.Fence.Scope || a.Generation != c.Fence.Generation {
			return nil, ErrStale
		}
		if _, ok := slices.BinarySearchFunc(c.Members, a.Member, compareMember); !ok {
			return nil, ErrScope
		}
		if !id(a.Producer) || !a.Address.IsValid() || a.Address.Is4In6() || a.Address.Zone() != "" ||
			a.Observed <= 0 || a.Expires <= a.Observed || a.Expires-a.Observed > 86400 || a.Expires > int64(maxCounter) {
			return nil, ErrInvalid
		}
		name, err := domainName(a.Name)
		if err != nil {
			return nil, err
		}
		a.Name = name
	}
	slices.SortFunc(c.Answers, func(a, b Answer) int {
		return cmp.Or(compareMember(a.Member, b.Member), a.Address.Compare(b.Address), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Producer, b.Producer))
	})
	idx := make(dnsIndex)
	for _, a := range c.Answers {
		key := dnsKey{a.Member, a.Address}
		list := idx[key]
		if len(list) >= 32 {
			return nil, ErrInvalid
		}
		if n := len(list); n > 0 && list[n-1].Name == a.Name && list[n-1].Producer == a.Producer {
			return nil, ErrConflict
		}
		idx[key] = append(list, a)
	}
	return idx, nil
}

// Names sharing an address can disagree about a rule. Do not select one
// based on arrival order or fall through to a permissive default.
func (idx dnsIndex) match(f Flow, domain string, now int64) (matches, known bool) {
	for _, a := range idx[dnsKey{f.Member, f.Dst}] {
		if now < a.Observed || now >= a.Expires {
			continue
		}
		hit := below(a.Name, domain)
		if known && matches != hit {
			return false, false
		}
		matches, known = hit, true
	}
	return
}

// NextDNSChange returns the earliest future boundary at which an answer
// becomes active or expires. Zero means no further change in this snapshot.
// The caller must separately invalidate plans on replacement of the snapshot.
func (p Plan) NextDNSChange(now int64) int64 {
	var next int64
	for _, a := range p.policy.Answers {
		for _, t := range [...]int64{a.Observed, a.Expires} {
			if t > now && (next == 0 || t < next) {
				next = t
			}
		}
	}
	return next
}

// NextFlowChange bounds a projected selector by DNS evidence for this
// member and address. A UDP rule without a domain must not inherit the
// expiration of an unrelated TCP decision on the same host.
func (p Plan) NextFlowChange(f Flow, now int64) int64 {
	for _, r := range p.policy.Rules {
		if r.Domain == "" || !r.matches(f) || (r.Class != "" && f.Class != "" && r.Class != f.Class) {
			continue
		}
		var next int64
		for _, a := range p.dns[dnsKey{f.Member, f.Dst}] {
			for _, at := range [...]int64{a.Observed, a.Expires} {
				if at > now && (next == 0 || at < next) {
					next = at
				}
			}
		}
		return next
	}
	return 0
}
