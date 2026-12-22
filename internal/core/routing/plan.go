// Package routing models a single profile in an isolated policy preview.
// It neither assigns clients to profiles nor applies rules to a host.
// The trusted caller supplies the current bindings and the revision fence.
package routing

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

var (
	ErrInvalid  = errors.New("invalid policy or flow")
	ErrConflict = errors.New("ambiguous policy")
	ErrStale    = errors.New("policy preconditions changed")
	ErrScope    = errors.New("client outside profile")
)

const maxCounter = 1<<53 - 1
const maxRules = 1024
const maxMembers = 4096

// Fence describes the observed base, including the current owner's epoch.
// Generation is the generation to be previewed, reserved by the caller.
type Fence struct {
	Scope                   string
	Base, Generation, Epoch uint64
}

type Member struct{ Client, Ingress string }

type Action string

const (
	Block  Action = "block"
	Direct Action = "direct"
	Route  Action = "route"
)

// A Route refers to an abstract exit. An empty reserve means block on loss.
// Explicit direct access is a separate action, never an implicit fallback.
type Target struct {
	Action        Action
	Exit, Reserve string
}

// Prefixes must be explicit, including /0. A zero port range means any.
// Protocol is tcp or udp. Empty Client, Ingress and Class are wildcards.
type Rule struct {
	ID, Source             string
	Domain                 string `json:",omitempty"`
	Priority               uint32
	Client, Ingress, Class string
	Direction, Protocol    string
	Src, Dst               netip.Prefix
	FirstPort, LastPort    uint16
	Target                 Target
}

type Candidate struct {
	Fence   Fence
	Members []Member
	Rules   []Rule
	Default Target
	Answers []Answer `json:",omitempty"`
}

// Plan retains no references to caller-owned mutable data.
type Plan struct {
	policy Candidate
	digest [32]byte
	exits  []string
	dns    dnsIndex
}

func (p Plan) Digest() [32]byte     { return p.digest }
func (p Plan) Preconditions() Fence { return p.policy.Fence }
func (p Plan) Exits() []string      { return slices.Clone(p.exits) }
func (p Plan) Rules() []Rule        { return slices.Clone(p.policy.Rules) }

func id(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func optional(s string) bool { return s == "" || id(s) }
func exitID(s string) bool   { return id(s) && s != string(Direct) && s != string(Block) }
func (t Target) valid() bool {
	switch t.Action {
	case Block, Direct:
		return t.Exit == "" && t.Reserve == ""
	case Route:
		return exitID(t.Exit) && (t.Reserve == "" || exitID(t.Reserve) && t.Reserve != t.Exit)
	}
	return false
}
func (f Fence) valid() bool {
	return id(f.Scope) && f.Base < maxCounter && f.Generation > 0 && f.Generation <= maxCounter && f.Epoch > 0 && f.Epoch <= maxCounter
}
func transport(direction, protocol string) bool {
	return (direction == "out" || direction == "in") && (protocol == "tcp" || protocol == "udp")
}
func (r Rule) valid() bool {
	return id(r.ID) && id(r.Source) && optional(r.Client) && optional(r.Ingress) && optional(r.Class) &&
		transport(r.Direction, r.Protocol) && r.Src.IsValid() && r.Dst.IsValid() &&
		!r.Src.Addr().Is4In6() && !r.Dst.Addr().Is4In6() && r.Src.Addr().BitLen() == r.Dst.Addr().BitLen() &&
		(r.FirstPort == 0 && r.LastPort == 0 || r.FirstPort > 0 && r.FirstPort <= r.LastPort) && r.Target.valid()
}
func (r Rule) applies(m Member) bool {
	return (r.Client == "" || r.Client == m.Client) && (r.Ingress == "" || r.Ingress == m.Ingress)
}
func intersects(a, b string) bool { return a == "" || b == "" || a == b }
func overlap(a, b Rule) bool {
	return a.Direction == b.Direction && a.Protocol == b.Protocol &&
		intersects(a.Client, b.Client) && intersects(a.Ingress, b.Ingress) && intersects(a.Class, b.Class) &&
		(a.Domain == "" || b.Domain == "" || below(a.Domain, b.Domain) || below(b.Domain, a.Domain)) &&
		a.Src.Overlaps(b.Src) && a.Dst.Overlaps(b.Dst) &&
		(a.FirstPort == 0 || b.FirstPort == 0 || a.FirstPort <= b.LastPort && b.FirstPort <= a.LastPort)
}
func compareMember(a, b Member) int {
	return cmp.Or(cmp.Compare(a.Client, b.Client), cmp.Compare(a.Ingress, b.Ingress))
}

// Compile validates the complete profile and normalizes unordered input.
// Lower numbers win. Reject equal-priority intersections even if today's
// members do not exercise them. No rule order depends on file ordering.
func Compile(c Candidate) (Plan, error) {
	if !c.Fence.valid() || len(c.Rules) > maxRules || len(c.Members) == 0 || len(c.Members) > maxMembers || !c.Default.valid() {
		return Plan{}, ErrInvalid
	}
	c.Members = slices.Clone(c.Members)
	slices.SortFunc(c.Members, compareMember)
	for i, m := range c.Members {
		if !id(m.Client) || !id(m.Ingress) {
			return Plan{}, ErrInvalid
		}
		if i > 0 && m == c.Members[i-1] {
			return Plan{}, ErrConflict
		}
	}
	dns, err := indexAnswers(&c)
	if err != nil {
		return Plan{}, err
	}
	c.Rules = append([]Rule{}, c.Rules...)
	seen := make(map[string]bool, len(c.Rules))
	exits := make(map[string]bool)
	add := func(t Target) {
		if t.Exit != "" {
			exits[t.Exit] = true
		}
		if t.Reserve != "" {
			exits[t.Reserve] = true
		}
	}
	add(c.Default)
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.Domain != "" {
			if r.Direction != "out" {
				return Plan{}, ErrInvalid
			}
			r.Domain, err = domainName(r.Domain)
			if err != nil {
				return Plan{}, err
			}
		}
		if !r.valid() {
			return Plan{}, ErrInvalid
		}
		if seen[r.ID] {
			return Plan{}, ErrConflict
		}
		if !slices.ContainsFunc(c.Members, r.applies) {
			return Plan{}, ErrScope
		}
		seen[r.ID] = true
		r.Src, r.Dst = r.Src.Masked(), r.Dst.Masked()
		add(r.Target)
	}
	slices.SortFunc(c.Rules, func(a, b Rule) int { return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.ID, b.ID)) })
	for i, a := range c.Rules {
		for _, b := range c.Rules[i+1:] {
			if a.Priority != b.Priority {
				break
			}
			if overlap(a, b) {
				return Plan{}, fmt.Errorf("%w: %s and %s", ErrConflict, a.ID, b.ID)
			}
		}
	}
	data, err := json.Marshal(c)
	if err != nil {
		return Plan{}, ErrInvalid
	}
	p := Plan{policy: c, dns: dns, digest: sha256.Sum256(append([]byte("routing.preview/v1\x00"), data...))}
	for exit := range exits {
		p.exits = append(p.exits, exit)
	}
	slices.Sort(p.exits)
	return p, nil
}
