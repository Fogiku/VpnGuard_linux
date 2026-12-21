package routing

import (
	"net/netip"
	"slices"
)

// Flow is a normalized, hypothetical TCP/UDP tuple. A blank Class means
// pending or unknown. Classification and binding freshness are checked
// upstream. This package never handles raw packets or authorizes writes.
type Flow struct {
	Member                     Member
	Class, Direction, Protocol string
	Src, Dst                   netip.Addr
	DstPort                    uint16
}

type Reason string

const (
	RuleMatch    Reason = "rule"
	DefaultMatch Reason = "default"
	PendingClass Reason = "pending_class"
	PendingDNS   Reason = "pending_dns"
	ReserveUsed  Reason = "reserve"
	NoExit       Reason = "exit_unavailable"
)

type Decision struct {
	RuleID, Source string
	Action         Action
	Exit           string
	Reason         Reason
}

func (r Rule) matches(f Flow) bool {
	return r.applies(f.Member) && r.Direction == f.Direction && r.Protocol == f.Protocol &&
		r.Src.Contains(f.Src) && r.Dst.Contains(f.Dst) &&
		(r.FirstPort == 0 || f.DstPort >= r.FirstPort && f.DstPort <= r.LastPort)
}

// Preview selects a target using a caller-supplied snapshot of available
// exits. Missing health is treated as down. All errors return a block.
func (p Plan) Preview(current Fence, f Flow, up map[string]bool) (Decision, error) {
	return p.PreviewAt(current, f, up, 0)
}

// PreviewAt uses a trusted clock. Without a clock Preview treats any
// relevant domain predicate as pending.
func (p Plan) PreviewAt(current Fence, f Flow, up map[string]bool, now int64) (Decision, error) {
	deny := Decision{Action: Block}
	if !current.valid() || current != p.policy.Fence {
		return deny, ErrStale
	}
	if _, ok := slices.BinarySearchFunc(p.policy.Members, f.Member, compareMember); !ok {
		return deny, ErrScope
	}
	if !optional(f.Class) || !transport(f.Direction, f.Protocol) || f.DstPort == 0 ||
		!f.Src.IsValid() || !f.Dst.IsValid() || f.Src.BitLen() != f.Dst.BitLen() ||
		f.Src.Is4In6() || f.Dst.Is4In6() || f.Src.Zone() != "" || f.Dst.Zone() != "" {
		return deny, ErrInvalid
	}
	target := p.policy.Default
	d := Decision{Reason: DefaultMatch}
	for _, r := range p.policy.Rules {
		if !r.matches(f) {
			continue
		}
		if r.Class != "" && f.Class != "" && r.Class != f.Class {
			continue
		}
		if r.Domain != "" {
			matches, known := p.dns.match(f, r.Domain, now)
			if !known {
				return Decision{RuleID: r.ID, Source: r.Source, Action: Block, Reason: PendingDNS}, nil
			}
			if !matches {
				continue
			}
		}
		// An unknown class must not bypass a higher priority restriction.
		if r.Class != "" && f.Class == "" {
			return Decision{RuleID: r.ID, Source: r.Source, Action: Block, Reason: PendingClass}, nil
		}
		d.RuleID, d.Source, d.Reason = r.ID, r.Source, RuleMatch
		target = r.Target
		break
	}
	d.Action, d.Exit = target.Action, target.Exit
	if d.Action == Route && !up[target.Exit] {
		if target.Reserve != "" && up[target.Reserve] {
			d.Exit, d.Reason = target.Reserve, ReserveUsed
		} else {
			d.Action, d.Exit, d.Reason = Block, "", NoExit
		}
	}
	return d, nil
}
