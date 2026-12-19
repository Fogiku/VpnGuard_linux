package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// All three receivers own the same destination in separate namespaces.
// Replies identify both the actual receiver and the post-NAT source.
// The queue counter verifies selection of zapret2, not DPI processing.
func TestLANWGMultiExitKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" || os.Getenv("VPNGUARD_TEST_WG_PATH") != "1" {
		t.Skip("requires disposable Linux netns with WireGuard and nft_queue")
	}
	oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt := S, Sim, DataDir, gatewayConfig.values, Mods, wgMod.d, rt
	t.Cleanup(func() {
		S, Sim, DataDir, gatewayConfig.values, Mods, wgMod.d, rt = oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt
	})
	S, Sim, DataDir = realSys{}, false, t.TempDir()
	const lan, wg, dest = "192.168.111.2", "10.99.0.2", "198.18.92.2"
	gatewayConfig.values = map[string]string{"wg.subnet": "10.99.0", "net.wan": "out0", "net.pinFlows": "true", ingressConfigKey: `[{"interface":"lan0","role":"lan","sources":["192.168.111.0/24"]}]`}
	kernelCommand(t, "ip", "link", "set", "lo", "up")
	kernelCommand(t, "sysctl", "-w", "net.ipv4.ip_forward=1")
	kernelCommand(t, "sysctl", "-w", "net.ipv4.conf.all.rp_filter=0")
	kernelCommand(t, "sysctl", "-w", "net.ipv4.conf.default.rp_filter=0")
	lanPID := connectLANFixture(t, "lan0", "192.168.111.1", lan)
	wgPID := testWGPair(t, "wg_server", 41001, "10.99.0.1", wg, wg+"/32", "0.0.0.0/0", false)
	kernelCommand(t, "nsenter", "-t", wgPID, "-n", "ip", "route", "add", "default", "dev", "wg_peer")
	pub, code := run("wg", "show", "wg_server", "peers")
	if code != 0 || len(strings.Fields(pub)) != 1 {
		t.Fatal("missing WG peer")
	}
	wgMod.d = wgData{Priv: "loaded", Clients: []*WgClient{{IP: wg, Pub: strings.TrimSpace(pub)}}}
	wanPID := connectLANFixture(t, "out0", "198.18.92.1", dest)
	start := func(pid, name string) {
		_, next := kernelPython(t, pid, "name='"+name+"'\n"+multiExitReceiver)
		if next() != "ready" {
			t.Fatalf("%s receiver failed", name)
		}
	}
	for _, ip := range []string{"198.18.92.3", "198.18.92.4"} {
		kernelCommand(t, "nsenter", "-t", wanPID, "-n", "ip", "addr", "add", ip+"/32", "dev", "peer0")
	}
	start(wanPID, "wan")
	for i, name := range []string{"vpn1", "vpn2"} {
		prefix := []string{"10.201.0.", "10.202.0."}[i]
		pid := testWGPair(t, name, 41003+i*2, prefix+"1", prefix+"2", "198.18.92.0/24", prefix+"1/32", true)
		for _, ip := range []string{dest, "198.18.92.3", "198.18.92.4"} {
			kernelCommand(t, "nsenter", "-t", pid, "-n", "ip", "addr", "add", ip+"/32", "dev", "wg_peer")
		}
		start(pid, name)
	}
	Mods = nil
	for _, m := range []*flowTestExit{
		{id: "direct", iface: "out0", mark: 0x14}, {id: "block", mark: 0x1f}, {id: "zapret", iface: "out0", mark: 0x13},
		{id: "meduza", iface: "vpn1", mark: 0x11, table: 101}, {id: "awg", iface: "vpn2", mark: 0x12, table: 102},
	} {
		m.setSt(0, true, "up", "")
		Mods = append(Mods, m)
	}
	rt = serviceTestModel(routeService{Name: "Media", Addresses: []string{dest}, Ports: []string{"tcp:443", "udp:443"}})
	rt.Services["chat"] = routeService{Name: "Chat", Domains: []string{"chat.test"}, Ports: []string{"tcp:443"}}
	rt.Services["files"] = routeService{Name: "Files", Domains: []string{"files.test"}, Ports: []string{"tcp:443"}}
	rt.Clients[wg] = "p1"
	rt.LAN = map[string]lanObject{lan: {Type: "device", Interface: "lan0", Profile: "p1"}}
	rules := []Rule{
		{ID: "disabled", Match: "tcp:443", Exit: "block", Disabled: true},
		{ID: "chat", Match: "service:chat", Exit: "meduza"},
		{ID: "files", Match: "service:files", Exit: "awg"},
		{ID: "media", Match: "service:office", Exit: "zapret"},
		{ID: "tcp", Match: "198.18.92.0/24 tcp:440-446", Exit: "meduza"},
		{ID: "deny", Match: "udp:445", Exit: "block"},
		{ID: "pair", Match: "1.0.0.1 udp:443", Exit: "direct"},
		{ID: "udp", Match: "udp:440-446", Exit: "awg"},
		{ID: "other", Last: true, Exit: "direct"},
	}
	rt.Profiles[0].Rules = rules
	if err := validateRoutes(&rt); err != nil {
		t.Fatal(err)
	}
	// Exercise the real service cache and compiler with deterministic DNS answers.
	previousDNS := routingDNS
	t.Cleanup(func() { routingDNS = previousDNS })
	answers := map[string]string{"cdn.chat.test": "198.18.92.3", "cdn.files.test": "198.18.92.4"}
	routingDNS = newDNSEngine(func(packet []byte) ([]byte, error) {
		q, err := dnsQuestion(packet, false)
		if err != nil {
			return nil, err
		}
		host := dnsName(q.Questions[0].Name.String())
		return dnsTestResponse(packet, dnsTestA(host, answers[host], 300)), nil
	})
	routingDNS.watchServices(rt)
	for name := range answers {
		q, _ := dnsRequest(name)
		if reply, err := dnsQuestion(routingDNS.serve(q, func() error { return nil }), true); err != nil || len(reply.Answers) != 1 {
			t.Fatalf("DNS fixture %s: %v", name, err)
		}
	}
	for round := 0; round < 3; round++ {
		if round == 1 {
			// The address is now covered by the network rule, outside the WG member set.
			rt.LAN = map[string]lanObject{"192.168.111.0/24": {Type: "network", Interface: "lan0", Profile: "p1"}}
		}
		if round == 2 {
			rules[3], rules[4] = rules[4], rules[3]
		}
		script, commands := Compile()
		if out, code := S.Run(10*time.Second, script, "nft", "-f", "-"); code != 0 {
			t.Fatalf("nft: %s", out)
		}
		if round == 0 {
			for _, args := range commands {
				if args[1] != "del" {
					kernelCommand(t, append([]string{"ip"}, args...)...)
				}
			}
			kernelCommand(t, "sysctl", "-w", "net.netfilter.nf_conntrack_acct=1")
		}
		tcp443 := "wan"
		if round == 2 {
			tcp443 = "vpn1"
		}
		for _, client := range []struct{ name, pid string }{{"LAN", lanPID}, {"WG", wgPID}} {
			prefix := "p1"
			if round > 0 && client.name == "LAN" {
				prefix = "lan_192.168.111.0/24"
			}
			before := readMultiExitCounts(t)
			out, code := run("nsenter", "-t", client.pid, "-n", "python3", "-c", multiExitClient, tcp443)
			t.Logf("round=%d input=%s %s", round, client.name, out)
			if code != 0 {
				t.Fatalf("client failed (exit %d)", code)
			}
			after := readMultiExitCounts(t)
			expected := map[string]uint64{"chat": 1, "files": 1, "media": 2, "tcp": 1, "udp": 1, "deny": 1, "other": 1, "disabled": 0}
			if round == 2 {
				expected["media"], expected["tcp"] = 1, 2
			}
			for id, n := range expected {
				tag := safeRuleTag(prefix + "_" + id)
				if delta := after[tag] - before[tag]; delta != n {
					t.Errorf("%s %s counted %d, want %d", client.name, id, delta, n)
				}
			}
			tcp, udp := after["queue.tcp"]-before["queue.tcp"], after["queue.udp"]-before["queue.udp"]
			t.Logf("%s queue 200 TCP=%d UDP=%d", client.name, tcp, udp)
			if (tcp > 0) != (round != 2) || udp != 1 {
				t.Errorf("wrong queue counts TCP=%d UDP=%d", tcp, udp)
			}
		}
	}
	if err := saveJSON(assignmentFile, legacyRouteResources()); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []string{lanPID, wgPID} {
		_, next := kernelPython(t, pid, `import socket,time
print("ready")
for i in range(32):
 for proto,port in [(socket.SOCK_STREAM,444),(socket.SOCK_DGRAM,443),(socket.SOCK_DGRAM,444)]:
  with socket.socket(socket.AF_INET,proto) as s:
   s.settimeout(3)
   s.connect(('198.18.92.2',port))
   if proto==socket.SOCK_DGRAM: s.send(b'probe')
   assert s.recv(64)
 time.sleep(.25)`)
		if next() != "ready" {
			t.Fatal("path sender unavailable")
		}
	}
	paths := measureClientPaths(t.Context(), nil)
	seen := map[string]bool{}
	for _, p := range paths.Flows {
		if p.Tx > 0 && p.Rx > 0 && p.Profile == 1 && p.PinMatch != nil && *p.PinMatch && p.PolicyMatch != nil && *p.PolicyMatch && p.Rule != 0 {
			seen[p.Ingress+"/"+p.Actual] = true
		}
	}
	t.Logf("Core client paths %s: %v", paths.Status, seen)
	for _, role := range []string{"lan", "wg"} {
		for _, exit := range []string{"meduza", "awg", "wan"} {
			if !seen[role+"/"+exit] {
				t.Fatalf("missing bidirectional path %s/%s: %+v", role, exit, paths)
			}
		}
	}
	// The test destinations live only on our isolated receiver. Exercise the
	// real pinned policy and NAT for both transports and both ingress roles.
	for _, target := range []string{"1.1.1.1", "1.0.0.1", "192.0.2.9"} {
		kernelCommand(t, "nsenter", "-t", wanPID, "-n", "ip", "addr", "add", target+"/32", "dev", "peer0")
		kernelCommand(t, "ip", "route", "add", target+"/32", "via", dest, "dev", "out0")
	}
	_, listen := kernelPython(t, wanPID, `import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('192.0.2.9',3478))
print("ready")
while True:
 data,addr=s.recvfrom(1024)
 s.sendto(data,addr)`)
	if listen() != "ready" {
		t.Fatal("UDP receiver failed")
	}
	for _, pid := range []string{lanPID, wgPID} {
		_, next := kernelPython(t, pid, `import socket,time
for i in range(34):
 for target,typ in [('1.1.1.1',socket.SOCK_STREAM),('192.0.2.9',socket.SOCK_DGRAM)]:
  with socket.socket(socket.AF_INET,typ) as s:
   s.settimeout(3)
   s.connect((target,3478 if typ==socket.SOCK_DGRAM else 443))
   if typ==socket.SOCK_DGRAM:s.send(b'test')
   assert s.recv(64)
 if not i: print("ready")
 time.sleep(.2)`)
		if next() != "ready" {
			t.Fatal("pair sender failed")
		}
	}
	session := &pairSession{udp: true, stun: []string{"192.0.2.9"}, peers: [2]string{lan, wg}, revision: routeRevision(rt)}
	paired := measureClientPaths(t.Context(), session)
	common := map[string]bool{}
	for _, flow := range paired.Flows {
		if (flow.Protocol == "udp") != flow.STUNTarget {
			t.Fatal("incorrect probe type")
		}
		if flow.PolicyMatch != nil && *flow.PolicyMatch && flow.Rx > 0 && flow.Expected == "direct" {
			common[flow.Ingress+"/"+flow.Protocol] = true
		}
	}
	if len(common) != 4 {
		t.Fatalf("paired window %+v got %v", paired, common)
	}
	t.Log("confirmed paired round trips", common)
}

func readMultiExitCounts(t *testing.T) map[string]uint64 {
	t.Helper()
	out, code := run("nft", "-j", "list", "table", "inet", "vpnguard")
	var z zapretTraffic
	rows, truncated, err := parseRuleCounts(out, ruleLabels(), &z)
	if code != 0 || truncated || err != nil || z.TCP == nil || z.UDP == nil {
		t.Fatalf("missing kernel counters: %v", err)
	}
	counts := map[string]uint64{"queue.tcp": z.TCP.Packets, "queue.udp": z.UDP.Packets}
	for _, r := range rows {
		if r.Packets != nil {
			counts[r.Tag] = *r.Packets
		}
	}
	return counts
}

const multiExitReceiver = `import socket,select
sockets=[]
for typ,ports in [(socket.SOCK_STREAM,[443,444]),(socket.SOCK_DGRAM,[443,444,445,447])]:
 for port in ports:
  s=socket.socket(socket.AF_INET,typ)
  s.bind(('0.0.0.0' if typ==socket.SOCK_STREAM else '198.18.92.2',port))
  if typ==socket.SOCK_STREAM: s.listen()
  sockets.append(s)
print('ready')
while True:
 for s in select.select(sockets,[],[])[0]:
  if s.type==socket.SOCK_STREAM:
   c,addr=s.accept()
   with c: c.sendall((name+'/'+addr[0]).encode())
  else:
   data,addr=s.recvfrom(1024)
   s.sendto((name+'/'+addr[0]).encode(),addr)`

const multiExitClient = `import socket,sys
sources={'wan':'198.18.92.1','vpn1':'10.201.0.1','vpn2':'10.202.0.1'}
for host,proto,port,expected in [
 (3,'tcp',443,'vpn1'),(4,'tcp',443,'vpn2'),(2,'tcp',443,sys.argv[1]),(2,'tcp',444,'vpn1'),
 (2,'udp',443,'wan'),(2,'udp',444,'vpn2'),(2,'udp',445,None),(2,'udp',447,'wan')]:
 address='198.18.92.'+str(host)
 with socket.socket(socket.AF_INET,socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM) as s:
  s.settimeout(4 if expected else 0.5)
  s.connect((address,port))
  if proto=='udp': s.send(b'x')
  try:
   result=s.makefile('rb').read() if proto=='tcp' else s.recv(64)
  except TimeoutError:
   if expected: raise
   result=b'block'
  want=expected+'/'+sources[expected] if expected else 'block'
  print(address,proto,port,result.decode(),flush=True)
  assert result.decode()==want,(result,want)`
