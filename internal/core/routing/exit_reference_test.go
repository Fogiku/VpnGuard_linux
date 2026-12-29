package routing

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestCoreExitReference(t *testing.T) {
	all := netip.MustParsePrefix("0.0.0.0/0")
	dest := netip.MustParseAddr("198.51.100.10")
	var policies []Candidate
	for i, scope := range []string{"home", "office"} {
		member := Member{Client: fmt.Sprintf("client%d", i), Ingress: "lan"}
		c := Candidate{Fence: Fence{Scope: scope, Generation: 1, Epoch: 1}, Members: []Member{member}, Default: Target{Action: Block},
			Answers: []Answer{{Member: member, Scope: scope, Producer: "dns", Name: "media.example", Address: dest, Generation: 1, Observed: 100, Expires: 110}}}
		for _, proto := range []string{"tcp", "udp"} {
			c.Rules = append(c.Rules, Rule{ID: "video_" + proto, Source: "legacy", Domain: "media.example", Priority: 1, Direction: "out", Protocol: proto, Src: all, Dst: all, Target: Target{Action: Route, Exit: []string{"a", "b"}[i], Reserve: []string{"b", "a"}[i]}})
		}
		policies = append(policies, c)
	}
	p, err := CompileProfiles(policies)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range policies {
		for _, proto := range []string{"tcp", "udp"} {
			f := Flow{Member: c.Members[0], Protocol: proto, Direction: "out", Src: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1)), Dst: dest, DstPort: 443}
			for mask := 0; mask < 4; mask++ {
				up := map[string]bool{"a": mask&1 != 0, "b": mask&2 != 0}
				for _, dns := range []string{"fresh", "expired"} {
					now := int64(109)
					if dns == "expired" {
						now++
					}
					d, err := p.PreviewAt(c.Fence, f, up, now)
					if err != nil || d.RuleID != "video_"+proto || d.Action != Block && d.Action != Route {
						t.Fatal(d, err)
					}
					selected := d.Exit
					if d.Action == Block {
						selected = "block"
					}
					if dns == "expired" && (d.Reason != PendingDNS || selected != "block") {
						t.Fatal(d)
					}
					fmt.Printf("VG_COMPARE %s %s %s %d %s %s %s\n", c.Fence.Scope, proto, dns, mask, d.RuleID, selected, d.Reason)
				}
			}
		}
	}
}
