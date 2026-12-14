package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDNSBoundEgressIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	oldS, oldSim, oldCfg, oldMods, oldData, oldRoutes := S, Sim, gatewayConfig.values, Mods, DataDir, rt
	t.Cleanup(func() {
		S, Sim, gatewayConfig.values, Mods, DataDir, rt = oldS, oldSim, oldCfg, oldMods, oldData, oldRoutes
	})
	S, Sim, gatewayConfig.values, DataDir, rt = realSys{}, false, map[string]string{}, t.TempDir(), defaultRoutes()
	Mods = nil
	type path struct {
		id, iface, peer, local, resolver string
		mark, table                      int
	}
	paths := []path{
		{"meduza", "vgdns1", "dns1", "198.18.21.1", "198.18.21.2", 0x11, 101},
		{"awg", "vgdns2", "dns2", "198.18.22.1", "198.18.22.2", 0x12, 102},
	}
	var script strings.Builder
	script.WriteString("table inet vg_dns_test {\n chain output {\n type filter hook output priority filter; policy accept;\n")
	for _, p := range paths {
		m := &flowTestExit{id: p.id, iface: p.iface, mark: p.mark, table: p.table}
		m.setSt(0, true, "ready", "")
		Register(m)
		pid := kernelNamespace(t)
		for _, cmd := range [][]string{
			{"ip", "link", "add", p.iface, "type", "veth", "peer", "name", p.peer},
			{"ip", "link", "set", p.peer, "netns", pid},
			{"ip", "addr", "add", p.local + "/24", "dev", p.iface},
			{"ip", "link", "set", p.iface, "up"},
			{"nsenter", "-t", pid, "-n", "ip", "addr", "add", p.resolver + "/24", "dev", p.peer},
			{"nsenter", "-t", pid, "-n", "ip", "link", "set", p.peer, "up"},
			{"ip", "route", "replace", p.resolver + "/32", "dev", p.iface, "table", fmt.Sprint(p.table)},
			{"ip", "rule", "add", "fwmark", fmt.Sprintf("0x%x", p.mark), "lookup", fmt.Sprint(p.table)},
		} {
			kernelCommand(t, cmd...)
		}
		_, read := kernelPython(t, pid, fmt.Sprintf(`
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((%q, 5354))
print("ready")
packet, peer = s.recvfrom(1024)
reply = bytearray(packet)
reply[2] |= 0x80
s.sendto(reply, peer)
`, p.resolver))
		if read() != "ready" {
			t.Fatal("resolver did not start")
		}
		fmt.Fprintf(&script, "ip daddr %s udp dport 5354 meta mark 0x%x oifname %q counter accept\n", p.resolver, p.mark, p.iface)
	}
	script.WriteString("udp dport 5354 counter drop\n }\n}\n")
	if out, code := S.Run(5*time.Second, script.String(), "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	query, err := dnsRequest("probe.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		gatewayConfig.values["dns.egress"], gatewayConfig.values["dns.upstream"] = p.id, p.resolver+":5354"
		reply, err := exchangeDNS(query)
		if err != nil {
			t.Fatalf("%s: %v", p.id, err)
		}
		if _, err := dnsQuestion(reply, true); err != nil {
			t.Fatalf("%s: invalid reply: %v", p.id, err)
		}
	}
	out, code := run("nft", "list", "table", "inet", "vg_dns_test")
	if code != 0 || strings.Count(out, "counter packets 1") != len(paths) || !strings.Contains(out, "counter packets 0 bytes 0 drop") {
		t.Fatalf("DNS did not use both declared interfaces and marks: %s", out)
	}
}
