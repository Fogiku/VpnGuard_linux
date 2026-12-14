package main

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestRouteMatchValidation(t *testing.T) {
	for _, bad := range []string{"tcp:70000", "udp:50-1", "tcp:0", "::ffff:192.0.2.1", "::ffff:192.0.2.0/120"} {
		if _, _, err := parseMatch(bad, false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	a, p, err := parseMatch("192.0.2.21/24\ttcp:00443", false)
	if err != nil || len(a) != 1 || a[0] != "192.0.2.0/24" || len(p) != 1 || p[0] != "tcp dport 443" {
		t.Fatal(a, p, err)
	}
}

func TestLANRuleEvidenceAndMissingDNS(t *testing.T) {
	setup(t)
	gatewayConfig.values["modules.wg"] = "false"
	gatewayConfig.values["net.wan"] = "eth0"
	gatewayConfig.values[ingressConfigKey] = `[{"interface":"lan0","role":"lan","sources":["192.168.201.0/24"]}]`
	rt = Routes{
		Profiles: []Profile{{ID: "p1", Rules: []Rule{{ID: "last", Exit: "direct", Last: true}}}},
		LAN: map[string]lanObject{
			"192.168.201.0/24": {Type: "network", Interface: "lan0", Profile: "p1"},
			"192.168.201.8":    {Type: "device", Interface: "lan0", Profile: "p1"},
		},
	}
	state := buildPageState("routes", 0, "")
	profiles := state["routes"].(map[string]any)["profiles"].([]map[string]any)
	tags := profiles[0]["rules"].([]ruleView)[0].Tags
	script, _ := Compile()
	if len(tags) != 3 {
		t.Fatal(tags)
	}
	for _, tag := range tags {
		if !strings.Contains(script, `comment "`+tag+`"`) {
			t.Fatal("panel and compiler disagree", tag)
		}
	}
	const condition = "example.test, tcp:443"
	previous := Routes{Profiles: []Profile{
		{ID: "p1", Rules: []Rule{{ID: "site", Match: condition}}},
		{ID: "p2", Rules: []Rule{{ID: "other", Match: "192.0.2.1"}}},
	}}
	plan := compiledRoutes{dnsConditions: map[string]string{"p1_site": condition}, missingDNS: map[string][]string{"p1_site": {"example.test"}}}
	if len(plan.uncertainDNS(previous, nil)) != 1 {
		t.Fatal("unrelated edit lost DNS protection")
	}
	previous.Profiles[0].Rules[0].Match = "example.test, udp:443"
	if len(plan.uncertainDNS(previous, nil)) != 0 {
		t.Fatal("explicit change of match incorrectly suppressed")
	}
}

func checkRouteCutover(t *testing.T, client, server string) {
	oldChange, oldA, oldIP, oldHash := activeRouteChange, applied, appliedIP, appliedKernelDigest
	defer func() { activeRouteChange, applied, appliedIP, appliedKernelDigest = oldChange, oldA, oldIP, oldHash }()
	mac, code := run("nsenter", "-t", server, "-n", "ip", "-j", "link", "show", "dev", "server1")
	if code != 0 {
		t.Fatal(mac)
	}
	var links []struct{ Address string }
	if err := json.Unmarshal([]byte(mac), &links); err != nil || len(links) != 1 {
		t.Fatal(mac, err)
	}
	kernelCommand(t, "ip", "neigh", "replace", "198.51.100.5", "lladdr", links[0].Address, "dev", "out1")
	_, ready := kernelPython(t, server, `import socket
s=socket.socket();s.bind(('198.51.100.5',9011));s.listen();print('ready',flush=True)
while True:
 c,peer=s.accept()
 import threading
 def answer(c,ip):
  with c:
   c.sendall(ip.encode());c.recv(16)
 threading.Thread(target=answer,args=(c,peer[0]),daemon=True).start()
`)
	if ready() != "ready" {
		t.Fatal("server unavailable")
	}
	kernelCommand(t, "nsenter", "-t", client, "-n", "ip", "link", "set", "lo", "up")
	_, serverReady := quicFixture(t, server, "server")
	if got := serverReady(); got != "ready" {
		t.Fatal(got)
	}
	for _, mode := range []struct{ pin, ingress string }{
		{"true", "wg"}, {"false", "wg"}, {"false", "zone"}, {"true", "lan"}, {"false", "lan"},
	} {
		t.Run(mode.ingress+"-pin-"+mode.pin, func(t *testing.T) {
			pin := mode.pin
			if mode.ingress != "wg" {
				gatewayConfig.values["modules.wg"] = "false"
				gatewayConfig.values[ingressConfigKey] = `[{"interface":"wg_server","role":"lan","sources":["10.253.0.0/24"]}]`
				rt.Clients["10.253.0.2"] = "p1"
			}
			if mode.ingress == "lan" {
				delete(rt.Clients, "10.253.0.2")
				rt.LAN = map[string]lanObject{"10.253.0.2": {Type: "device", Interface: "wg_server", Access: "allow", Profile: "p1"}}
			}
			gatewayConfig.values["net.pinFlows"] = pin
			gatewayConfig.values["zapret.enabled"] = "false"
			rt.Profiles[0].Rules = []Rule{{ID: "all", Exit: "direct", Last: true}}
			apply := func() {
				t.Helper()
				before, err := snapshotRoutes()
				if err != nil {
					t.Fatal(err)
				}
				activeRouteChange = &routeChange{ID: "12", Before: before}
				if err := applyLocked("kernel test"); err != nil {
					t.Fatal(err)
				}
			}
			apply()
			quicInput, quicLine := quicFixture(t, client, "client")
			io.WriteString(quicInput, "probe\n")
			if got := quicLine(); got != "192.0.2.1" {
				t.Fatal("initial HTTP/3 path", got)
			}
			input, line := kernelPython(t, client, `import socket,sys
def tcp(port):
 s=socket.create_connection(('198.51.100.5',port),timeout=4)
 return s
steady=tcp(9001)
changed=tcp(9011)
print(changed.recv(100).decode(),flush=True)
sys.stdin.readline()
steady.sendall(b'x')
print(steady.recv(64).decode(),flush=True)
with tcp(9011) as fresh: print(fresh.recv(100).decode(),flush=True)
`)
			if line() != "192.0.2.1" {
				t.Fatal("wrong original exit")
			}
			rt.Profiles[0].Rules = []Rule{{ID: "select", Match: "198.51.100.0/24, tcp:9011, udp:9443", Exit: "meduza"}, {ID: "all", Exit: "direct", Last: true}}
			apply()
			if lastFlowChange.Rules["p1_select"]+lastFlowChange.Expired < 2 || strings.Join(lastFlowChange.Interfaces["p1_select"], ",") != "out1" {
				t.Fatalf("pin=%s: %+v", pin, lastFlowChange)
			}
			io.WriteString(quicInput, "reconnect\n")
			if got := quicLine(); got != "192.0.3.1" {
				t.Fatal("new HTTP/3 exit", got)
			}
			io.WriteString(input, "probe\n")
			if stable, newFlow := line(), line(); stable != "192.0.2.1|x" || newFlow != "192.0.3.1" {
				t.Fatalf("pin=%s stable=%s fresh=%s", pin, stable, newFlow)
			}
			if routeDrift() {
				t.Fatal("healthy plan reported as drift")
			}
			kernelCommand(t, "ip", "-4", "rule", "del", "pref", "1101")
			if !routeDrift() || observedRules.Load() != nil {
				t.Fatal("missing IP selector not reported")
			}
			kernelCommand(t, "nft", "flush", "chain", "inet", "vpnguard", "classify")
			apply()
			if routeDrift() {
				t.Fatal("repair did not restore the accepted plan")
			}
			if err := checkLivePlan(compileRoutesForTest(t)); err != nil {
				t.Fatal(err)
			}
			out, _ := run("nft", "list", "chain", "inet", "vpnguard", "classify")
			if mode.ingress != "wg" {
				if !strings.Contains(out, "goto client_policy") {
					t.Fatal("LAN classifier was not restored")
				}
				out, _ = run("nft", "list", "chain", "inet", "vpnguard", "client_policy")
			}
			if !strings.Contains(out, "p1_select") {
				t.Fatalf("pin=%s failed to repair nft", pin)
			}
			if mode.ingress == "wg" {
				const source = "10.253.0.2"
				original := rt.Profiles
				defer func() {
					rt.Profiles = original
					delete(rt.Overrides, source)
					delete(rt.Clients, source)
				}()
				preferred := Rule{ID: "voice", Match: "198.51.100.5 udp:9443", Exit: "direct"}
				rt.Overrides[source] = []Rule{preferred}
				apply()
				if lastFlowChange.Rules["ov_"+source+"_voice"] == 0 {
					t.Fatal("personal override missed active QUIC", lastFlowChange)
				}
				io.WriteString(quicInput, "reconnect\n")
				if got := quicLine(); got != "192.0.2.1" {
					t.Fatal("personal exit", got)
				}
				// Replace the override with an equivalent higher-priority
				// profile rule. The current HTTP/3 session must survive.
				delete(rt.Overrides, source)
				rt.Clients[source] = "p2"
				second := Profile{ID: "p2", Rules: []Rule{preferred, original[0].Rules[0], original[0].Rules[1]}}
				rt.Profiles = append(rt.Profiles, second)
				apply()
				if lastFlowChange.Removed != 0 {
					t.Fatal("equivalent profile reset an active session", lastFlowChange)
				}
				io.WriteString(quicInput, "probe\n")
				if got := quicLine(); got != "192.0.2.1" {
					t.Fatal("inherited exit", got)
				}
				second.Rules[0], second.Rules[1] = second.Rules[1], second.Rules[0]
				apply()
				if lastFlowChange.Rules["p2_select"] == 0 {
					t.Fatal("priority change missed active QUIC", lastFlowChange)
				}
				io.WriteString(quicInput, "reconnect\n")
				if got := quicLine(); got != "192.0.3.1" {
					t.Fatal("changed priority exit", got)
				}
			}
		})
	}
}

func compileRoutesForTest(t *testing.T) compiledRoutes {
	t.Helper()
	reg, err := resolveRouteRegistry(false)
	if err != nil {
		t.Fatal(err)
	}
	return compileRoutes(reg)
}
