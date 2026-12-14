package main

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSharedWANLANIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	oldS, oldSim, oldData, oldCfg, oldMods := S, Sim, DataDir, gatewayConfig.values, Mods
	t.Cleanup(func() { S, Sim, DataDir, gatewayConfig.values, Mods = oldS, oldSim, oldData, oldCfg, oldMods })
	S, Sim, DataDir = realSys{}, false, t.TempDir()
	gatewayConfig.values = map[string]string{
		"net.wan": "shared0", "net.pinFlows": "true",
		ingressConfigKey: `[{"interface":"shared0","role":"lan","sources":["192.168.90.50/32"],"shared":true}]`,
	}
	direct := &flowTestExit{id: "direct", iface: "shared0", mark: 0x14}
	vpn := &flowTestExit{id: "meduza", iface: "unrouted0", mark: 0x11}
	block := &flowTestExit{id: "block", mark: 0x1f}
	direct.setSt(0, true, "ready", "")
	vpn.setSt(0, true, "ready", "")
	Mods = []Module{direct, vpn, block}

	pc, upstream := kernelNamespace(t), kernelNamespace(t)
	kernelCommand(t, "ip", "link", "add", "shared0", "type", "bridge")
	kernelCommand(t, "ip", "addr", "add", "192.168.90.2/24", "dev", "shared0")
	kernelCommand(t, "ip", "link", "set", "shared0", "up")
	for i, peer := range []struct{ port, ns, addr string }{
		{"client0", pc, "192.168.90.50/24"}, {"provider0", upstream, "192.168.90.1/24"},
	} {
		kernelCommand(t, "ip", "link", "add", peer.port, "type", "veth", "peer", "name", "node0")
		kernelCommand(t, "ip", "link", "set", "node0", "netns", peer.ns)
		kernelCommand(t, "ip", "link", "set", peer.port, "master", "shared0")
		kernelCommand(t, "ip", "link", "set", peer.port, "up")
		kernelCommand(t, "nsenter", "-t", peer.ns, "-n", "ip", "addr", "add", peer.addr, "dev", "node0")
		kernelCommand(t, "nsenter", "-t", peer.ns, "-n", "ip", "link", "set", "node0", "up")
		if i == 0 {
			kernelCommand(t, "nsenter", "-t", peer.ns, "-n", "ip", "addr", "add", "192.168.90.51/32", "dev", "node0")
		}
	}
	kernelCommand(t, "ip", "route", "add", "default", "via", "192.168.90.1", "dev", "shared0")
	kernelCommand(t, "nsenter", "-t", pc, "-n", "ip", "route", "add", "default", "via", "192.168.90.2", "dev", "node0")
	kernelCommand(t, "nsenter", "-t", upstream, "-n", "ip", "link", "set", "lo", "up")
	kernelCommand(t, "nsenter", "-t", upstream, "-n", "ip", "addr", "add", "198.18.92.2/32", "dev", "lo")
	kernelCommand(t, "sysctl", "-w", "net.ipv4.ip_forward=1")

	load := func(t *testing.T, script string, command ...string) {
		t.Helper()
		if out, code := S.Run(5*time.Second, script, command[0], command[1:]...); code != 0 {
			t.Fatalf("nft exit %d: %s\n%s", code, out, script)
		}
	}
	ping := func(source string, allowed bool) {
		t.Helper()
		cmd := exec.Command("nsenter", "-t", pc, "-n", "ping", "-4", "-c", "1", "-W", "1", "-I", source, "198.18.92.2")
		out, err := cmd.CombinedOutput()
		if (err == nil) != allowed {
			t.Fatalf("source %s expected allowed=%t: %v %s", source, allowed, err, out)
		}
		if err != nil {
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
				t.Fatalf("test did not execute a ping: %v %s", err, out)
			}
		}
	}
	zones, err := configuredIngress()
	if err != nil {
		t.Fatal(err)
	}
	load(t, ingressGuardRules(zones, wgMod.iface()), "nft", "-f", "-")
	load(t, `table inet upstream {
 chain check {
  type filter hook input priority filter; policy accept;
  ip daddr 198.18.92.2 ip protocol icmp ip saddr 192.168.90.2 counter accept
  ip daddr 198.18.92.2 ip protocol icmp counter drop
 }
}
`, "nsenter", "-t", upstream, "-n", "nft", "-f", "-")

	model := Routes{Profiles: []Profile{{ID: "p1", Rules: []Rule{{ID: "default", Exit: "direct", Last: true}}}}}
	reg := routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}
	ping("192.168.90.50", false)
	load(t, compileRouteModel(reg, model, nil).nft, "nft", "-f", "-")
	ping("192.168.90.50", false)
	if err := markIngressGuardReady(); err != nil {
		t.Fatal(err)
	}
	ping("192.168.90.50", true)
	ping("192.168.90.51", false)
	out, code := run("nft", "-j", "list", "table", "inet", "vpnguard")
	if code != 0 {
		t.Fatal(out)
	}
	observed := readLANObservations(out)
	for _, ip := range []string{"192.168.90.50", "192.168.90.51"} {
		var found bool
		for _, row := range observed {
			found = found || row.IP == ip && row.Interface == "shared0" && validLANMAC(row.LinkMAC)
		}
		if !found {
			t.Fatalf("no passive Ethernet observation for %s: %+v", ip, observed)
		}
	}
	totals := make(map[string]packetTotals)
	clients := make(map[string]ingressClientTraffic)
	_, _, err = parsePolicyCounters(out, nil, &zapretTraffic{}, totals, clients)
	if err != nil || totals["upload.shared0"].Packets != 1 || totals["download.shared0"].Packets != 1 ||
		clients["192.168.90.50"].Download == nil || clients["192.168.90.51"].Upload != nil {
		t.Fatalf("shared counters: %v %v %v", err, totals, clients)
	}
	model.Profiles[0].Rules[0].Exit = "meduza"
	load(t, compileRouteModel(reg, model, nil).nft, "nft", "-f", "-")
	ping("192.168.90.50", false)
	upstreamRules, code := run("nsenter", "-t", upstream, "-n", "nft", "list", "chain", "inet", "upstream", "check")
	if code != 0 || !strings.Contains(upstreamRules, "counter packets 1 bytes") || !strings.Contains(upstreamRules, "counter packets 0 bytes 0 drop") {
		t.Fatalf("WAN saw unexpected ports or source IPv4 addresses: %s", upstreamRules)
	}
	// The same physical link can carry IPv6 frames without making it an IPv6 router.
	kernelCommand(t, "ip", "-6", "addr", "add", "2001:db8:90::2/64", "dev", "shared0", "nodad")
	kernelCommand(t, "nsenter", "-t", pc, "-n", "ip", "-6", "addr", "add", "2001:db8:90::50/64", "dev", "node0", "nodad")
	kernelCommand(t, "nsenter", "-t", upstream, "-n", "ip", "-6", "addr", "add", "2001:db8:90::1/64", "dev", "node0", "nodad")
	kernelCommand(t, "nsenter", "-t", upstream, "-n", "ip", "-6", "addr", "add", "2001:db8:91::1/128", "dev", "lo", "nodad")
	kernelCommand(t, "ip", "-6", "route", "add", "2001:db8:91::/64", "via", "2001:db8:90::1", "dev", "shared0")
	kernelCommand(t, "nsenter", "-t", pc, "-n", "ip", "-6", "route", "add", "default", "via", "2001:db8:90::2", "dev", "node0")
	kernelCommand(t, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
	cmd := exec.Command("nsenter", "-t", pc, "-n", "ping", "-6", "-c", "1", "-W", "1", "2001:db8:91::1")
	if output, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("shared ingress let IPv6 escape: %s", output)
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		t.Fatalf("IPv6 canary did not run: %v %s", err, output)
	}
	t.Run("device-behind-router", func(t *testing.T) {
		client, target := kernelNamespace(t), kernelNamespace(t)
		routerIP := func(args ...string) {
			kernelCommand(t, append([]string{"nsenter", "-t", upstream, "-n", "ip"}, args...)...)
		}
		for _, peer := range []struct {
			port, pid, routerAddr, peerAddr, gateway string
		}{
			{"frompc0", client, "192.168.100.1/24", "192.168.100.199/24", "192.168.100.1"},
			{"toinet0", target, "198.18.93.1/24", "198.18.93.2/24", "198.18.93.1"},
		} {
			routerIP("link", "add", peer.port, "type", "veth", "peer", "name", "peer0")
			routerIP("link", "set", "peer0", "netns", peer.pid)
			routerIP("addr", "add", peer.routerAddr, "dev", peer.port)
			routerIP("link", "set", peer.port, "up")
			kernelCommand(t, "nsenter", "-t", peer.pid, "-n", "ip", "addr", "add", peer.peerAddr, "dev", "peer0")
			kernelCommand(t, "nsenter", "-t", peer.pid, "-n", "ip", "link", "set", "peer0", "up")
			kernelCommand(t, "nsenter", "-t", peer.pid, "-n", "ip", "route", "add", "default", "via", peer.gateway)
		}
		kernelCommand(t, "nsenter", "-t", upstream, "-n", "sysctl", "-w", "net.ipv4.ip_forward=1")
		routerIP("route", "add", "198.18.93.2/32", "via", "192.168.90.2", "dev", "node0", "table", "101")
		routerIP("rule", "add", "from", "192.168.100.0/24", "lookup", "101", "priority", "100")
		row := gatewayInterface{Name: "shared0", Addresses: []string{"192.168.90.2/24"}}
		addr := netip.MustParseAddr("192.168.100.199")
		if sharedPortRoutesDevice(row, addr) {
			t.Fatal("default route accepted as a routed device path")
		}
		kernelCommand(t, "ip", "route", "add", addr.String()+"/32", "via", "192.168.90.1", "dev", "shared0")
		if !sharedPortRoutesDevice(row, addr) {
			path, _ := run("ip", "-4", "-j", "route", "get", "fibmatch", addr.String())
			t.Fatalf("explicit host route rejected: %s", path)
		}

		kernelCommand(t, "ip", "route", "del", addr.String()+"/32", "via", "192.168.90.1", "dev", "shared0")
		kernelCommand(t, "ip", "route", "add", "192.168.100.0/24", "via", "192.168.90.1", "dev", "shared0")
		kernelCommand(t, "nsenter", "-t", client, "-n", "ip", "addr", "add", "192.168.100.200/32", "dev", "peer0")

		gatewayConfig.values[ingressConfigKey] = `[{"interface":"shared0","role":"lan","sources":["192.168.90.50/32","192.168.100.0/24"],"shared":true}]`
		zones, err := configuredIngress()
		if err != nil {
			t.Fatal(err)
		}
		load(t, ingressGuardRules(zones, wgMod.iface()), "nft", "-f", "-")
		model.Profiles[0].Rules[0].Exit = "direct"
		model.Profiles = append(model.Profiles, Profile{ID: "blocked", Rules: []Rule{{ID: "default", Exit: "block", Last: true}}})
		model.LAN = map[string]lanObject{
			"192.168.100.0/24": {Type: "network", Interface: "shared0", Via: "192.168.90.1", Profile: "blocked"},
			"192.168.100.199":  {Type: "device", Interface: "shared0", Via: "192.168.90.1", Profile: "p1", Access: "allow"},
		}
		load(t, compileRouteModel(reg, model, nil).nft, "nft", "-f", "-")
		if err := markIngressGuardReady(); err != nil {
			t.Fatal(err)
		}
		load(t, `table inet routed_target {
 chain check {
  type filter hook input priority filter; policy accept;
  ip protocol icmp ip saddr != 192.168.90.2 counter drop
 }
}
`, "nsenter", "-t", target, "-n", "nft", "-f", "-")
		remotePing := func(source string, allowed bool) {
			t.Helper()
			cmd := exec.Command("nsenter", "-t", client, "-n", "ping", "-4", "-c", "1", "-W", "1", "-I", source, "198.18.93.2")
			result, err := cmd.CombinedOutput()
			if (err == nil) != allowed {
				t.Fatalf("routed source %s expected allowed=%t: %v %s", source, allowed, err, result)
			}
			if err != nil {
				if failure, ok := err.(*exec.ExitError); !ok || failure.ExitCode() != 1 {
					t.Fatalf("routed canary did not run: %v %s", err, result)
				}
			}
		}
		remotePing("192.168.100.199", true)
		remotePing("192.168.100.200", false)
		ping("192.168.90.50", true)
		kernelCommand(t, "nsenter", "-t", client, "-n", "ping", "-4", "-c", "1", "-W", "1", "-I", addr.String(), "192.168.90.2")
		connections := func() string {
			t.Helper()
			out, code := run("conntrack", "-L", "-f", "ipv4", "-p", "icmp", "-s", addr.String())
			if code != 0 {
				t.Fatal(out)
			}
			return out
		}
		before := connections()
		if !strings.Contains(before, "dst=198.18.93.2") || !strings.Contains(before, "dst=192.168.90.2") {
			t.Fatalf("expected transit and gateway connections: %s", before)
		}
		reset, err := resetManagedFlows()
		if err != nil {
			t.Fatal(reset, err)
		}
		after := connections()
		if strings.Contains(after, "dst=198.18.93.2") || !strings.Contains(after, "dst=192.168.90.2") {
			t.Fatalf("reset must remove transit and keep gateway connections: %s", after)
		}
		t.Log(reset)

		kernelCommand(t, "ip", "route", "del", "192.168.100.0/24", "via", "192.168.90.1", "dev", "shared0")
		model.LAN["192.168.90.50"] = lanObject{Type: "device", Interface: "shared0", MAC: "02:1a:2b:3c:4d:5e"}
		load(t, compileRouteModel(reg, model, nil).nft, "nft", "-f", "-")
		remotePing("192.168.100.199", false)
		ping("192.168.90.50", false)
		t.Log("Same-port CIDR policy, device override, explicit return-route withdrawal and MAC pin verified")
	})
	t.Log("same-port IPv4 forwarding, SNAT, counters and VPN fail-closed verified")
}
