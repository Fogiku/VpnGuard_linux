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
	for _, pin := range []string{"true", "false"} {
		t.Run("pin-"+pin, func(t *testing.T) {
			cfgMap["net.pinFlows"] = pin
			cfgMap["zapret.enabled"] = "false"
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
			if lastFlowChange.Rules["p1_select"]+lastFlowChange.Expired < 2 {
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
			kernelCommand(t, "nft", "flush", "chain", "inet", "vpnguard", "classify")
			kernelCommand(t, "ip", "-4", "rule", "del", "pref", "1101")
			apply()
			if err := checkLivePlan(compileRoutesForTest(t)); err != nil {
				t.Fatal(err)
			}
			out, _ := run("nft", "list", "chain", "inet", "vpnguard", "classify")
			if !strings.Contains(out, "p1_select") {
				t.Fatalf("pin=%s failed to repair nft", pin)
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
