package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func kernelNamespace(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("unshare", "--net", "sleep", "600")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	pid := strconv.Itoa(cmd.Process.Pid)
	for i := 0; i < 100; i++ {
		own, _ := os.Readlink("/proc/self/ns/net")
		child, _ := os.Readlink("/proc/" + pid + "/ns/net")
		if child != "" && child != own {
			return pid
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("namespace creation timed out")
	return ""
}

func kernelCommand(t *testing.T, args ...string) {
	t.Helper()
	if out, code := run(args[0], args[1:]...); code != 0 {
		t.Fatalf("%v: %s", args, out)
	}
}

func kernelPython(t *testing.T, pid, script string) (io.WriteCloser, func() string) {
	t.Helper()
	cmd := exec.Command("nsenter", "-t", pid, "-n", "python3", "-u", "-c", script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Process.Kill(); cmd.Wait() })
	lines := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()
	return stdin, func() string {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("python exited: %s", stderr.String())
			}
			return line
		case <-time.After(10 * time.Second):
			t.Fatalf("python timeout: %s", stderr.String())
			return ""
		}
	}
}

func TestTcpFlowPinningIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt := S, Sim, DataDir, gatewayConfig.values, Mods, wgMod.d, rt
	t.Cleanup(func() {
		S, Sim, DataDir, gatewayConfig.values, Mods, wgMod.d, rt = oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt
	})
	S, Sim, DataDir = realSys{}, false, t.TempDir()
	gatewayConfig.values = map[string]string{"net.pinFlows": "true", "net.wan": "out0"}
	Mods = nil
	for _, m := range []*flowTestExit{{id: "direct", iface: "out0", mark: 0x14}, {id: "meduza", iface: "out1", mark: 0x11, table: 101}, {id: "block", mark: 0x1f}} {
		m.setSt(0, true, "up", "")
		Mods = append(Mods, m)
	}
	wgMod.d = wgData{Priv: "loaded", Clients: []*WgClient{{IP: "10.253.0.2"}}}
	rt = Routes{Profiles: []Profile{{ID: "p1", Name: "test", Rules: []Rule{{ID: "all", Exit: "direct", Last: true}}}}, Clients: map[string]string{}, Overrides: map[string][]Rule{}, Policy: map[string]ExitPolicy{}}
	client, server := kernelNamespace(t), kernelNamespace(t)
	commands := [][]string{
		{"ip", "link", "add", "wg_server", "type", "veth", "peer", "name", "client0"}, {"ip", "link", "set", "client0", "netns", client},
		{"ip", "addr", "add", "10.253.0.1/24", "dev", "wg_server"}, {"ip", "link", "set", "wg_server", "up"},
		{"nsenter", "-t", client, "-n", "ip", "addr", "add", "10.253.0.2/24", "dev", "client0"}, {"nsenter", "-t", client, "-n", "ip", "link", "set", "client0", "up"}, {"nsenter", "-t", client, "-n", "ip", "route", "add", "default", "via", "10.253.0.1"},
		{"ip", "link", "add", "out0", "type", "veth", "peer", "name", "server0"}, {"ip", "link", "set", "server0", "netns", server},
		{"ip", "addr", "add", "192.0.2.1/24", "dev", "out0"}, {"ip", "link", "set", "out0", "up"},
		{"nsenter", "-t", server, "-n", "ip", "addr", "add", "192.0.2.2/24", "dev", "server0"}, {"nsenter", "-t", server, "-n", "ip", "link", "set", "server0", "up"},
		{"ip", "link", "add", "out1", "type", "veth", "peer", "name", "server1"}, {"ip", "link", "set", "server1", "netns", server},
		{"ip", "addr", "add", "192.0.3.1/24", "dev", "out1"}, {"ip", "link", "set", "out1", "up"},
		{"nsenter", "-t", server, "-n", "ip", "addr", "add", "192.0.3.2/24", "dev", "server1"}, {"nsenter", "-t", server, "-n", "ip", "link", "set", "server1", "up"},
		{"nsenter", "-t", server, "-n", "ip", "addr", "add", "198.51.100.5/32", "dev", "lo"}, {"nsenter", "-t", server, "-n", "ip", "link", "set", "lo", "up"},
		{"ip", "route", "add", "default", "via", "192.0.2.2"}, {"ip", "route", "add", "default", "via", "192.0.3.2", "table", "101"}, {"ip", "rule", "add", "fwmark", "0x11", "lookup", "101", "priority", "1101"},
		{"sysctl", "-w", "net.ipv4.ip_forward=1"},
	}
	for _, cmd := range commands {
		kernelCommand(t, cmd...)
	}
	apply := func() {
		t.Helper()
		script, _ := Compile()
		if out, code := S.Run(5*time.Second, script, "nft", "-f", "-"); code != 0 {
			t.Fatal(out)
		}
	}
	apply()
	if os.Getenv("VPNGUARD_EGRESS_PROFILE") == "1" {
		checkDPIThroughput(t, client, server, apply)
		apply()
	}
	if os.Getenv("VPNGUARD_UDP_RECOVERY") == "1" {
		t.Run("udp_recovery", func(t *testing.T) { checkUDPRecovery(t, client, server, apply) })
	}
	_, serverLine := kernelPython(t, server, `import socket,threading
def echo(c,peer):
 with c:
  while True:
   data=c.recv(4096)
   if not data:return
   c.sendall(peer[0].encode()+b'|'+data)
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('198.51.100.5',9001));s.listen();print('ready',flush=True)
while True:
 c,p=s.accept();threading.Thread(target=echo,args=(c,p),daemon=True).start()
`)
	if serverLine() != "ready" {
		t.Fatal("echo server not ready")
	}
	if os.Getenv("VPNGUARD_TEST_POLICY_CUTOVER") == "1" {
		t.Run("apply_reconcile", func(t *testing.T) { checkRouteCutover(t, client, server) })
		return
	}
	if os.Getenv("VPNGUARD_FLOW_LOAD") == "1" {
		checkEstablishedFlowsUnderLoad(t, client, apply)
	}
	input, line := kernelPython(t, client, `import socket,sys
def connect(port):
 s=socket.socket();s.settimeout(5);s.bind(('10.253.0.2',port));s.connect(('198.51.100.5',9001));return s
def receive(s,size):
 data=b''
 while len(data)<size:
  part=s.recv(size-len(data))
  if not part:raise RuntimeError('TCP closed')
  data+=part
 return data.decode()
def exchange(s,data):
 s.sendall(data);print(receive(s,len(data)+10),flush=True)
old=connect(41003);exchange(old,b'before')
sys.stdin.readline();exchange(old,b'after');new=connect(41004);exchange(new,b'new')
sys.stdin.readline();new.settimeout(0.5);new.sendall(b'during-down')
try:print('unexpected:'+new.recv(4096).decode(),flush=True)
except socket.timeout:print('blocked',flush=True)
sys.stdin.readline();new.settimeout(5);print(receive(new,len(b'during-down')+10),flush=True);exchange(old,b'old-still-alive')
`)
	expect := func(want string) {
		t.Helper()
		if got := line(); got != want {
			t.Fatalf("want %q, got %q", want, got)
		}
	}
	expect("192.0.2.1|before")
	rt.Profiles[0].Rules[0].Exit = "meduza"
	apply()
	io.WriteString(input, "change\n")
	expect("192.0.2.1|after")
	expect("192.0.3.1|new")
	mod("meduza").(*flowTestExit).setSt(2, false, "down", "")
	apply()
	io.WriteString(input, "down\n")
	expect("blocked")
	mod("meduza").(*flowTestExit).setSt(0, true, "up", "")
	apply()
	io.WriteString(input, "up\n")
	expect("192.0.3.1|during-down")
	expect("192.0.2.1|old-still-alive")
	// Локальная сеть имеет приоритет перед VPN и состоянием внешнего интернета.
	gatewayConfig.values["net.localNetworks"] = "198.51.100.5/32"
	mod("direct").(*flowTestExit).setSt(2, false, "internet down", "")
	apply()
	output, code := run("nsenter", "-t", client, "-n", "python3", "-c", `import socket;s=socket.socket();s.settimeout(3);s.bind(('10.253.0.2',41005));s.connect(('198.51.100.5',9001));s.sendall(b'local');print(s.recv(4096).decode())`)
	if code != 0 || strings.TrimSpace(output) != "192.0.2.1|local" {
		t.Fatalf("local bypass: %s", output)
	}
	probe := `table inet management_probe {
 chain count { type filter hook postrouting priority 150; policy accept; tcp sport 41006 oifname "out0" counter; }
}
`
	if out, code := S.Run(time.Second, probe+"\n", "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	// Даже сокет с VPN-меткой должен отправить управление через main.
	kernelCommand(t, "python3", "-c", `import socket;s=socket.socket();s.settimeout(3);s.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,0x11);s.bind(('192.0.2.1',41006));s.connect(('198.51.100.5',9001));s.sendall(b'management');assert s.recv(4096)`)
	counts, _ := run("nft", "list", "table", "inet", "management_probe")
	match := regexp.MustCompile(`counter packets ([0-9]+)`).FindStringSubmatch(counts)
	if len(match) != 2 || match[1] == "0" {
		t.Fatalf("management output did not use main: %s", counts)
	}
	t.Run("application_failover_and_geo", func(t *testing.T) { checkApplicationFailoverKernel(t, client, server) })
}

func checkApplicationFailoverKernel(t *testing.T, client, server string) {
	gatewayConfig.values["net.localNetworks"] = ""
	mod("direct").(*flowTestExit).setSt(0, true, "up", "")
	oldDNS, oldEvidence := routingDNS, applicationEvidence.Rows
	oldGeo := geoEvidence.rows
	t.Cleanup(func() { routingDNS, applicationEvidence.Rows, geoEvidence.rows = oldDNS, oldEvidence, oldGeo })
	application := ApplicationPolicy{URL: "https://office.example:9001/", IPv4: "198.51.100.5"}
	target, err := application.target()
	if err != nil {
		t.Fatal(err)
	}
	rt.Applications = map[string]ApplicationPolicy{"office": application}
	rt.Profiles[0].Rules = []Rule{{ID: "app", Title: "office", Match: "app:office", Exit: "direct"}, {ID: "all", Exit: "block", Last: true}}
	rt.Policy["direct"] = ExitPolicy{Reserves: []string{"meduza"}}
	now := time.Now()
	routingDNS = newDNSEngine(nil)
	routingDNS.peers = map[dnsPeerKey]*dnsPeerStats{
		{"WG", "10.253.0.2"}: {answers: []dnsSentAnswer{{name: "office.example", addresses: map[string]time.Time{"198.51.100.5": now.Add(time.Minute)}}}},
	}
	applicationEvidence.Rows = map[string]applicationObservation{
		"office/direct/meduza": {At: now.Unix(), Active: true,
			Revision: applicationRevision(target, "direct", "meduza", dnsEgressBinding{"out0", 0x14}, dnsEgressBinding{"out1", 0x11})},
	}
	apply := func() {
		t.Helper()
		script, _ := Compile()
		if out, code := S.Run(5*time.Second, script, "nft", "-f", "-"); code != 0 {
			t.Fatalf("application rules: %s\n%s", out, script)
		}
	}
	probe := `import socket,sys
s=socket.socket();s.settimeout(1.0);s.bind(('10.253.0.2',int(sys.argv[1])))
try:
 s.connect(('198.51.100.5',9001));s.sendall(b'app');print(s.recv(4096).decode())
except TimeoutError: print('blocked')
`
	expect := func(port, want string) {
		t.Helper()
		out, code := run("nsenter", "-t", client, "-n", "python3", "-c", probe, port)
		if code != 0 || strings.TrimSpace(out) != want {
			t.Fatalf("port %s: got %q with status %d, want %q", port, out, code, want)
		}
	}
	apply()
	expect("41010", "192.0.3.1|app")
	for _, cmd := range [][]string{
		{"sysctl", "-w", "net.ipv6.conf.all.forwarding=1"},
		{"ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "wg_server", "nodad"},
		{"ip", "-6", "addr", "add", "2001:db8:2::1/64", "dev", "out0", "nodad"},
		{"nsenter", "-t", server, "-n", "ip", "-6", "addr", "add", "2001:db8:2::2/64", "dev", "server0", "nodad"},
		{"nsenter", "-t", client, "-n", "ip", "-6", "addr", "add", "2001:db8:1::2/64", "dev", "client0", "nodad"},
		{"nsenter", "-t", client, "-n", "ip", "-6", "route", "add", "default", "via", "2001:db8:1::1"},
		{"ip", "route", "del", "default", "table", "101"},
	} {
		kernelCommand(t, cmd...)
	}
	counters := `table inet app_leak_test {
  chain input_probe { type filter hook prerouting priority -300; policy accept;
    iifname "wg_server" ip6 daddr 2001:db8:2::2 udp dport 41012 counter comment "ipv6_canary"
  }
  chain detect { type filter hook postrouting priority 150; policy accept;
    oifname "out0" ip daddr 198.51.100.5 tcp sport { 41011,41013 } counter comment "ipv4_leak"
    oifname "out0" ip6 daddr 2001:db8:2::2 udp dport 41012 counter comment "ipv6_leak"
  }
}
`
	if out, code := S.Run(time.Second, counters, "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	expect("41011", "blocked") // The private RPDB table has vanished, while the adapter still reports ready.
	kernelCommand(t, "nsenter", "-t", client, "-n", "python3", "-c", `import socket;s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.sendto(b'canary',('2001:db8:2::2',41012))`)
	kernelCommand(t, "ip", "route", "add", "default", "via", "192.0.3.2", "table", "101")
	application.Country = "DE"
	rt.Applications["office"] = application
	apply()
	expect("41013", "blocked")
	t.Setenv("VPNGUARD_GEO_ENDPOINT", "https://location.example/")
	t.Setenv("VPNGUARD_GEO_IPV4", "192.0.2.100")
	proof, err := configuredGeoEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	link, err := net.InterfaceByName("out1")
	if err != nil {
		t.Fatal(err)
	}
	geoEvidence.rows = map[string]geoProof{"meduza": {Country: "DE", Iface: "out1", Index: link.Index, Source: proof, Until: time.Now().Add(time.Minute)}}
	apply()
	expect("41014", "192.0.3.1|app")
	counts, code := run("nft", "list", "table", "inet", "app_leak_test")
	if code != 0 {
		t.Fatal(counts)
	}
	for _, name := range []string{"ipv4_leak", "ipv6_leak"} {
		if !strings.Contains(counts, "counter packets 0 bytes 0 comment "+strconv.Quote(name)) {
			t.Fatalf("unexpected leakage: %s", counts)
		}
	}
	if !regexp.MustCompile(`counter packets [1-9][0-9]* bytes [0-9]+ comment "ipv6_canary"`).MatchString(counts) {
		t.Fatalf("IPv6 canary did not enter the gateway: %s", counts)
	}
	t.Run("dynamic_udp_failover", func(t *testing.T) {
		const ip = "198.51.100.5"
		_, ready := kernelPython(t, server, `import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('198.51.100.5',9003));print('ready',flush=True)
while True:
 data,p=s.recvfrom(1024);s.sendto(p[0].encode()+b'|'+data,p)
`)
		if ready() != "ready" {
			t.Fatal("UDP peer was not ready")
		}
		p := ApplicationPolicy{URL: "https://office.example:9003/", Transport: "quic"}
		rt.Applications = map[string]ApplicationPolicy{"office": p}
		target, err := p.target()
		if err != nil {
			t.Fatal(err)
		}
		target.addr = netip.MustParseAddrPort(ip + ":9003")
		gatewayConfig.values["net.pinFlows"] = "true"
		routingDNS.peers[dnsPeerKey{"WG", "10.253.0.2"}].answers[0].addresses[ip] = time.Now().Add(time.Minute)
		probeUDP := func(port, want string) {
			t.Helper()
			out, code := run("nsenter", "-t", client, "-n", "python3", "-c", `import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.253.0.2',int(sys.argv[1])));s.settimeout(1)
s.sendto(b'data',('198.51.100.5',9003))
try: print(s.recv(4096).decode())
except TimeoutError: print('blocked')
`, port)
			if code != 0 || strings.TrimSpace(out) != want {
				t.Fatalf("UDP %s: got %q with status %d, want %q", port, out, code, want)
			}
			t.Logf("UDP %s: %s", port, want)
		}
		apply()
		probeUDP("41015", "192.0.2.1|data")
		key := applicationTargetKey("office", "direct", "meduza", target)
		applicationEvidence.Rows[key] = applicationObservation{At: time.Now().Unix(), Active: true, Source: "quic",
			Revision: applicationRevision(target, "direct", "meduza", dnsEgressBinding{"out0", 0x14}, dnsEgressBinding{"out1", 0x11})}
		apply()
		probeUDP("41016", "192.0.3.1|data")
		delete(routingDNS.peers[dnsPeerKey{"WG", "10.253.0.2"}].answers[0].addresses, ip)
		apply()
		probeUDP("41017", "blocked")
	})
}

// Exercise existing sockets while the default for newly classified connections changes.
func checkEstablishedFlowsUnderLoad(t *testing.T, client string, apply func()) {
	t.Helper()
	input, line := kernelPython(t, client, `import concurrent.futures, socket, sys, threading, time
ready = threading.Barrier(5, timeout=6)
stop = threading.Event()
def stream():
    with socket.create_connection(('198.51.100.5', 9001), timeout=4) as sock:
        expected = b'192.0.2.1|x'
        count = 0
        while not stop.is_set():
            sock.sendall(b'x')
            response = bytearray()
            while len(response) < len(expected):
                part = sock.recv(len(expected)-len(response))
                if not part: raise RuntimeError('closed TCP connection')
                response.extend(part)
            if response != expected: raise RuntimeError('established flow changed exit')
            count += 1
            if count == 1: ready.wait()
            time.sleep(0.02)
        return count
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    workers = [pool.submit(stream) for _ in range(4)]
    ready.wait()
    print('ready', flush=True)
    sys.stdin.readline()
    stop.set()
    print(' '.join(str(w.result()) for w in workers), flush=True)
`)
	if line() != "ready" {
		t.Fatal("TCP load did not start")
	}
	start := time.Now()
	for i := 0; i < 12; i++ {
		for _, exit := range []string{"meduza", "direct"} {
			rt.Profiles[0].Rules[0].Exit = exit
			apply()
			time.Sleep(time.Second)
		}
	}
	if _, err := io.WriteString(input, "stop\n"); err != nil {
		t.Fatal(err)
	}
	counts := strings.Fields(line())
	if len(counts) != 4 {
		t.Fatalf("missing stream results: %v", counts)
	}
	for _, value := range counts {
		n, err := strconv.Atoi(value)
		if err != nil || n < 24 {
			t.Fatalf("insufficient confirmed exchanges: %v", counts)
		}
	}
	t.Logf("24 policy changes over %s, acknowledged TCP exchanges per socket: %v", time.Since(start).Round(time.Millisecond), counts)
}
