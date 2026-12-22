// Package linux implements an isolated IPv4 policy executor for a disposable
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

	"vpnguard/internal/netapi"
)

type Path uint8

const (
	Block Path = iota
	ExitA
	ExitB
)

// Entry identifies one outbound selector. All source ports are covered.
// No identifier, name or address from a wire command is interpolated.
type Entry struct {
	Ingress, Protocol   string
	Source, Destination netip.Addr
	Port                uint16
	Path                Path
}

type Program struct {
	apply, undo      netapi.Plan
	script, expected string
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
// digest. The two next-hop tables are provisioned by the lab. Only nft
// objects belong to this executor. Forwarding to the wrong exit is denied.
func Compile(policy [32]byte, epoch, generation uint64, w netapi.Window, entries []Entry) (Program, error) {
	if policy == [32]byte{} || len(entries) == 0 || len(entries) > 256 {
		return Program{}, netapi.ErrInvalid
	}
	rows := slices.Clone(entries)
	slices.SortFunc(rows, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(a.Ingress, b.Ingress), a.Source.Compare(b.Source), a.Destination.Compare(b.Destination), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Port, b.Port))
	})
	for i, e := range rows {
		if (e.Ingress != "vglan" && e.Ingress != "vgwg") || (e.Protocol != "tcp" && e.Protocol != "udp") || !e.Source.Is4() || !e.Destination.Is4() || !e.Source.IsGlobalUnicast() || !e.Destination.IsGlobalUnicast() || e.Port == 0 || e.Path > ExitB {
			return Program{}, netapi.ErrInvalid
		}
		if i > 0 {
			prev := rows[i-1]
			prev.Path = e.Path
			if prev == e {
				return Program{}, netapi.ErrConflict
			}
		}
	}
	script, expected := render(rows)
	body, err := json.Marshal([]any{"isolated-ipv4/v1", policy, rows, script})
	if err != nil {
		return Program{}, netapi.ErrInvalid
	}
	digest := sha256.Sum256(body)
	res := []netapi.Resource{{Namespace: "lab", Kind: "nft", ID: table},
		{Namespace: "lab", Kind: "mark", ID: "a", Mark: 101, Mask: 0xffffffff}, {Namespace: "lab", Kind: "mark", ID: "b", Mark: 102, Mask: 0xffffffff}}
	stage := func(phase netapi.Phase) (netapi.Plan, error) {
		return netapi.Stage(phase, epoch, generation, digest, w, netapi.Linux|netapi.IPv4, res)
	}
	apply, err := stage(netapi.Apply)
	if err != nil {
		return Program{}, err
	}
	undo, err := stage(netapi.Compensate)
	if err != nil {
		return Program{}, err
	}
	return Program{apply, undo, script, expected}, nil
}

// Build the atomic batch and the expected stateless 'nft -nn -y' listing
// together. Never flush an existing table, even on a retry.
func render(rows []Entry) (string, string) {
	var batch, listing strings.Builder
	fmt.Fprintf(&batch, "create table inet %s\n", table)
	fmt.Fprintf(&listing, "table inet %s {\n", table)
	chain := func(name, hook string, priority int, rules []string) {
		header := fmt.Sprintf("type filter hook %s priority %d; policy accept;", hook, priority)
		fmt.Fprintf(&batch, "add chain inet %s %s { %s }\n", table, name, header)
		fmt.Fprintf(&listing, "chain %s {\n%s\n", name, header)
		for _, rule := range rules {
			fmt.Fprintf(&batch, "add rule inet %s %s %s\n", table, name, rule)
			fmt.Fprintln(&listing, rule)
		}
		fmt.Fprintln(&listing, "}")
	}
	var selectPath, guard []string
	for _, e := range rows {
		verdict := "drop"
		if e.Path != Block {
			verdict = fmt.Sprintf("meta mark set 0x%08x accept", 100+int(e.Path))
		}
		selectPath = append(selectPath, fmt.Sprintf("iifname %q ip saddr %s ip daddr %s %s dport %d %s", e.Ingress, e.Source, e.Destination, e.Protocol, e.Port, verdict))
	}
	for _, ingress := range []string{"vglan", "vgwg"} {
		deny := fmt.Sprintf("iifname %q drop", ingress)
		selectPath = append(selectPath, deny)
		for i, out := range []string{"vgouta", "vgoutb"} {
			guard = append(guard, fmt.Sprintf("iifname %q oifname %q meta mark 0x%08x accept", ingress, out, 101+i))
		}
		guard = append(guard, deny)
	}
	chain("select_path", "prerouting", -150, selectPath)
	chain("verify_path", "forward", 0, guard)
	fmt.Fprintln(&listing, "}")
	return batch.String(), listing.String()
}
