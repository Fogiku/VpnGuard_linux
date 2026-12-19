package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// Reproduce the two positive mark overlaps on a disposable kernel. Only the
// fixture changes rules. Compare both routing families and nft around collection.
func TestCoreReportIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires disposable Linux netns")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if self == "" || host == "" || host == self {
		t.Fatal("isolated network namespace required")
	}
	oldS, oldDir, oldSim := S, DataDir, Sim
	S, DataDir, Sim = realSys{}, t.TempDir(), false
	t.Cleanup(func() { S, DataDir, Sim = oldS, oldDir, oldSim })
	// Minimal test kernels may have veth but no dummy driver. These probes
	// only consult the FIB. Both endpoints stay in the disposable namespace.
	if os.Getenv("VPNGUARD_CORE_REPORT_VETH") == "1" {
		t.Log("using isolated veth pair")
		kernelCommand(t, "ip", "link", "add", "sampleA", "type", "veth", "peer", "name", "sampleB")
	} else {
		kernelCommand(t, "ip", "link", "add", "sampleA", "type", "dummy")
		kernelCommand(t, "ip", "link", "add", "sampleB", "type", "dummy")
	}
	for _, args := range []string{
		"link set lo up", "link set sampleA up", "link set sampleB up",
		"addr add 192.0.2.1/24 dev sampleA", "addr add 203.0.113.1/24 dev sampleB",
		"-4 route add default dev sampleA", "-4 route add default dev sampleB table 52807",
		"-4 rule add priority 1201 fwmark 0x40000000/0x40000000 lookup main",
		"-4 rule add priority 28814 fwmark 0x4d555052 lookup 52807",
		"-4 rule add priority 28815 fwmark 0x4d555350 lookup main",
		"-4 rule add priority 28816 lookup main suppress_prefixlength 0",
		"-4 rule add priority 28817 not fwmark 52807 lookup 52807",
		"-6 rule add priority 28814 fwmark 0x4d555052 lookup 52807",
	} {
		kernelCommand(t, strings.Fields("ip "+args)...)
	}
	const fixture = "table inet extra_private {\n chain sampleHook { type filter hook postrouting priority -112; policy accept;\n tcp dport 443 queue num 200 bypass\n udp dport 443 queue num 201 bypass\n }\n}\n"
	if out, c := S.Run(time.Second, fixture, "nft", "-f", "-"); c != 0 {
		t.Fatal(out)
	}
	snapshot := func() string {
		var state strings.Builder
		for _, cmd := range []string{"ip -4 rule show", "ip -6 rule show", "nft list ruleset"} {
			fields := strings.Fields(cmd)
			out, c := S.Run(time.Second, "", fields[0], fields[1:]...)
			if c != 0 {
				t.Fatal(out)
			}
			state.WriteString(out)
		}
		return state.String()
	}
	for _, earlier := range []bool{true, false} {
		if !earlier {
			kernelCommand(t, "ip", "-4", "rule", "del", "priority", "1201")
		}
		before := snapshot()
		raw, err := collectCoreReport(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if before != snapshot() {
			t.Fatal("collection mutated rules")
		}
		report := raw.(coreReport)
		data, _ := json.Marshal(report)
		for _, secret := range []string{"sampleA", "extra_private", "sampleHook", "192.0.2.1"} {
			if strings.Contains(string(data), secret) {
				t.Fatal("raw identifier in report")
			}
		}
		if report.RoutingIPv4 == nil || len(report.RoutingIPv4.MarkRules) != 3 {
			t.Fatal("missing marked rules")
		}
		m := report.RoutingIPv4.MarkRules
		for _, r := range m[:2] {
			if r.Check == nil || r.Check.Control == nil || (len(r.EarlierLookups) > 0) != earlier {
				t.Fatalf("incomplete lookup %+v", r)
			}
			if earlier && (len(r.Check.PairTargets) != 2 || r.Check.PairTargets[0] == nil || r.Check.PairTargets[1] == nil || r.Check.PairTargets[0].SameTable != r.Check.Control.SameTable) {
				t.Fatal("missing paired FIB probes")
			}
			t.Logf("earlier=%t priority=%d result=%+v", earlier, *r.Priority, r.Check.Control)
		}
		if m[0].Check.Control.SameTable == earlier || !m[1].Check.Control.SameTable || m[0].TableDefaultSeen == nil || !*m[0].TableDefaultSeen || m[0].TableRef == 0 || m[0].TableRef != m[2].TableRef || !m[2].Negated {
			t.Fatal("incorrect route attribution")
		}
		found := false
		if report.RoutingIPv6 != nil {
			for _, r := range report.RoutingIPv6.Rules {
				if r.Priority != nil && *r.Priority == 28814 && r.HasMark {
					found = true
				}
			}
		}
		if !found {
			t.Fatal("missing IPv6 evidence")
		}
		var net struct {
			InetEvidence struct {
				Tables []struct {
					Queues []struct {
						Number   int
						Hook     string
						Priority int
					}
				}
			}
		}
		if json.Unmarshal(report.Inventory["network"], &net) != nil || len(net.InetEvidence.Tables) != 1 {
			t.Fatal(string(report.Inventory["network"]))
		}
		q := net.InetEvidence.Tables[0].Queues
		if len(q) != 2 || q[0].Number != 200 || q[1].Number != 201 || q[0].Hook != "postrouting" || q[0].Priority != -112 {
			t.Fatal(string(report.Inventory["network"]))
		}
	}
}
