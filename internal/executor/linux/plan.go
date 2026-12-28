// Package linux implements an isolated dual-stack policy executor for a disposable
// gateway. It has no production entry point. The trusted host supplies the
// exact flow set and the operation authority independently of the request.
package linux

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"vpnguard/internal/netapi"
)

type Path uint8

const (
	Block Path = iota
	ExitA
	ExitB
)

// Entry identifies one outbound selector.
// No identifier, name or address from a wire command is interpolated.
type Entry struct {
	Ingress, Protocol   string
	Source, Destination netip.Addr
	Port                uint16
	Path                Path
	// A nonzero source port restricts this entry to an already established,
	// marked connection. Zero is the static policy for all source ports.
	SourcePort uint16 `json:",omitempty"`
	// Optional earlier deadline, e.g. a DNS binding or classification lease.
	// Zero inherits the program deadline. Never extend the program window.
	Until int64
}

type Program struct {
	apply, undo      netapi.Plan
	script, expected string
	features         netapi.Features
	hold             bool
}

const table = "vg_core_lab"

func (p Program) Plan(phase netapi.Phase) netapi.Plan {
	switch phase {
	case netapi.Apply:
		return p.apply
	case netapi.Compensate:
		return p.undo
	default:
		return netapi.Plan{}
	}
}

// Compile binds both the original policy and its exact projection to the
// digest, including every managed route, rule and nft statement.
func Compile(policy [32]byte, epoch, generation uint64, w netapi.Window, entries []Entry) (Program, error) {
	return compile(policy, epoch, generation, w, entries, false)
}

// CompileGuarded retains the exact forwarding deny rule between generations.
// Only destruction of the disposable namespace releases the final guard.
func CompileGuarded(policy [32]byte, epoch, generation uint64, w netapi.Window, entries []Entry) (Program, error) {
	return compile(policy, epoch, generation, w, entries, true)
}

func compile(policy [32]byte, epoch, generation uint64, w netapi.Window, entries []Entry, hold bool) (Program, error) {
	// Kernel packet timestamps are nanoseconds. Refuse unrepresentable
	// dates instead of wrapping a permit into another time interval.
	if w.From <= 0 || w.Until <= w.From || w.Until > (1<<63-1)/1_000_000_000 {
		return Program{}, netapi.ErrInvalid
	}
	if policy == [32]byte{} || len(entries) == 0 || len(entries) > 256 {
		return Program{}, netapi.ErrInvalid
	}
	rows := slices.Clone(entries)
	slices.SortFunc(rows, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(a.Ingress, b.Ingress), a.Source.Compare(b.Source), a.Destination.Compare(b.Destination), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Port, b.Port), cmp.Compare(a.SourcePort, b.SourcePort))
	})
	features := netapi.Linux | netapi.Conntrack
	for i, e := range rows {
		if e.Until != 0 && (e.Until <= w.From || e.Until > w.Until || e.Path == Block) {
			return Program{}, netapi.ErrInvalid
		}
		if (e.Ingress != "vglan" && e.Ingress != "vgwg") || (e.Protocol != "tcp" && e.Protocol != "udp") || e.Source.BitLen() != e.Destination.BitLen() || e.Source.Is4In6() || e.Destination.Is4In6() || e.Source.Zone() != "" || e.Destination.Zone() != "" || !e.Source.IsGlobalUnicast() || !e.Destination.IsGlobalUnicast() || e.Port == 0 || e.Path > ExitB {
			return Program{}, netapi.ErrInvalid
		}
		if e.Source.Is4() {
			features |= netapi.IPv4 | netapi.NAT
		} else {
			features |= netapi.IPv6
		}
		if i > 0 {
			prev := rows[i-1]
			// An earlier deadline is not a disambiguator. For each endpoint
			// the wildcard sorts first and overlaps every exact source port.
			prev.Path, prev.Until = e.Path, e.Until
			if prev.SourcePort == 0 {
				prev.SourcePort = e.SourcePort
			}
			if prev == e {
				return Program{}, netapi.ErrConflict
			}
		}
	}
	script, expected := render(rows, w)
	ops := operations(features)
	guard, _ := render(nil, netapi.Window{})
	domain := "isolated-dual/v4"
	if hold {
		domain = "isolated-dual-guarded/v1"
	}
	body, err := json.Marshal([]any{domain, policy, rows, script, guard, ops})
	if err != nil {
		return Program{}, netapi.ErrInvalid
	}
	digest := sha256.Sum256(body)
	res := []netapi.Resource{{Namespace: "lab", Kind: "nft", ID: table},
		{Namespace: "lab", Kind: "mark", ID: "a", Mark: 101, Mask: 0xffffffff}, {Namespace: "lab", Kind: "mark", ID: "b", Mark: 102, Mask: 0xffffffff}}
	for _, op := range ops {
		res = append(res, netapi.Resource{Namespace: "lab", Kind: op.Kind, ID: "v" + op.Family + op.Table})
	}
	stage := func(phase netapi.Phase) (netapi.Plan, error) {
		return netapi.Stage(phase, epoch, generation, digest, w, features, res)
	}
	apply, err := stage(netapi.Apply)
	if err != nil {
		return Program{}, err
	}
	undo, err := stage(netapi.Compensate)
	if err != nil {
		return Program{}, err
	}
	return Program{apply, undo, script, expected, features, hold}, nil
}

// Build the atomic batch and the expected stateless 'nft -nn -y' listing
// together. Never flush an existing table, even on a retry.
func render(rows []Entry, window netapi.Window) (string, string) {
	var batch, listing strings.Builder
	fmt.Fprintf(&batch, "create table inet %s\n", table)
	fmt.Fprintf(&listing, "table inet %s {\n", table)
	chain := func(name, kind, hook string, priority int, rules []string) {
		header := fmt.Sprintf("type %s hook %s priority %d; policy accept;", kind, hook, priority)
		fmt.Fprintf(&batch, "add chain inet %s %s { %s }\n", table, name, header)
		fmt.Fprintf(&listing, "chain %s {\n%s\n", name, header)
		for _, rule := range rules {
			fmt.Fprintf(&batch, "add rule inet %s %s %s\n", table, name, rule)
			fmt.Fprintln(&listing, rule)
		}
		fmt.Fprintln(&listing, "}")
	}
	// Clear untrusted marks, but leave local traffic (including NDP) alone.
	var selectPath, guard, nat []string
	stamp := func(sec int64) string { return time.Unix(sec, 0).UTC().Format(time.DateTime) }
	for _, ingress := range []string{"vglan", "vgwg"} {
		selectPath = append(selectPath, fmt.Sprintf("iifname %q meta mark set 0x00000000", ingress))
		if len(rows) > 0 {
			// Enforce the lease on every forwarded packet, even when the
			// controller is down. Keep the final per-ingress drop in place.
			guard = append(guard, fmt.Sprintf("iifname %q meta time < %q drop", ingress, stamp(window.From)),
				fmt.Sprintf("iifname %q meta time >= %q drop", ingress, stamp(window.Until)))
			for i, out := range []string{"vgouta", "vgoutb"} {
				guard = append(guard, fmt.Sprintf("iifname %q oifname %q meta mark 0x%08x accept", ingress, out, 101+i))
			}
		}
		guard = append(guard, fmt.Sprintf("iifname %q drop", ingress))
	}
	has4 := false
	for _, e := range rows {
		family := "ip6"
		if e.Source.Is4() {
			family = "ip"
			has4 = true
		}
		match := fmt.Sprintf("iifname %q %s saddr %s %s daddr %s", e.Ingress, family, e.Source, family, e.Destination)
		if e.SourcePort != 0 {
			match += fmt.Sprintf(" %s sport %d", e.Protocol, e.SourcePort)
		}
		match += fmt.Sprintf(" %s dport %d", e.Protocol, e.Port)
		if e.Until != 0 {
			selectPath = append(selectPath, fmt.Sprintf("%s meta time >= %q drop", match, stamp(e.Until)))
		}
		if e.Path != Block {
			// Keep an established connection only on its original approved
			// path. Rewriting its ct mark would silently move the packet
			// while conntrack still holds the old NAT binding.
			mark := fmt.Sprintf("0x%08x", 100+int(e.Path))
			if e.SourcePort != 0 {
				// Observing a socket is not permission to create another,
				// even on reuse of exactly the same five-tuple.
				selectPath = append(selectPath, match+" ct state established ct mark "+mark+" meta mark set "+mark+" accept")
			} else {
				selectPath = append(selectPath,
					match+" ct mark "+mark+" meta mark set "+mark+" accept",
					match+" ct state new ct mark 0x00000000 meta mark set "+mark+" ct mark set meta mark accept")
			}
		}
		// Includes an existing connection with a different mark, a foreign
		// mark, or an unmarked established tuple. Never flush conntrack.
		selectPath = append(selectPath, match+" drop")
	}
	if len(rows) > 0 {
		chain("select_path", "filter", "prerouting", -150, selectPath)
	}
	chain("verify_path", "filter", "forward", 0, guard)
	// NFPROTO_IPV4 is 2, as emitted by the numeric nft -nn read-back.
	if has4 {
		for i, out := range []string{"vgouta", "vgoutb"} {
			nat = append(nat, fmt.Sprintf("oifname %q meta mark 0x%08x meta nfproto 2 masquerade", out, 101+i))
		}
		chain("source_nat", "nat", "postrouting", 100, nat)
	}
	fmt.Fprintln(&listing, "}")
	return batch.String(), listing.String()
}
