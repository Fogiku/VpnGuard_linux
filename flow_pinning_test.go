package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type flowTestExit struct {
	base
	id, iface   string
	mark, table int
}

func (m *flowTestExit) ID() string    { return m.id }
func (m *flowTestExit) Name() string  { return m.id }
func (m *flowTestExit) Color() string { return "" }
func (m *flowTestExit) Tick()         {}
func (m *flowTestExit) Exit() *Exit {
	return &Exit{Iface: m.iface, Mark: m.mark, Table: m.table, Block: m.id == "block"}
}

// Настоящий UDP-поток проходит через veth. Все интерфейсы создаются внутри
// отдельного network namespace; клиент имеет ещё одно временное пространство.
func TestFlowPinningIsolatedKernel(t *testing.T) {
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
	clientNS := exec.Command("unshare", "--net", "sleep", "90")
	if err := clientNS.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { clientNS.Process.Kill(); clientNS.Wait() }()
	pid := strconv.Itoa(clientNS.Process.Pid)
	// Ждём создания пространства клиента до переноса интерфейса.
	for i := 0; i < 100; i++ {
		own, _ := os.Readlink("/proc/self/ns/net")
		other, _ := os.Readlink("/proc/" + pid + "/ns/net")
		if other != "" && own != other {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	commands := [][]string{
		{"ip", "link", "add", "wg_server", "type", "veth", "peer", "name", "client0"},
		{"ip", "link", "set", "client0", "netns", pid},
		{"ip", "addr", "add", "10.253.0.1/24", "dev", "wg_server"}, {"ip", "link", "set", "wg_server", "up"},
		{"nsenter", "-t", pid, "-n", "ip", "addr", "add", "10.253.0.2/24", "dev", "client0"},
		{"nsenter", "-t", pid, "-n", "ip", "link", "set", "client0", "up"},
		{"nsenter", "-t", pid, "-n", "ip", "route", "add", "default", "via", "10.253.0.1"},
		{"ip", "link", "add", "out0", "type", "veth", "peer", "name", "sink0"}, {"ip", "link", "set", "sink0", "up"}, {"ip", "addr", "add", "192.0.2.1/24", "dev", "out0"}, {"ip", "link", "set", "out0", "up"},
		{"ip", "link", "add", "out1", "type", "veth", "peer", "name", "sink1"}, {"ip", "link", "set", "sink1", "up"}, {"ip", "addr", "add", "192.0.3.1/24", "dev", "out1"}, {"ip", "link", "set", "out1", "up"},
		{"ip", "route", "add", "default", "dev", "out0"}, {"ip", "route", "add", "default", "dev", "out1", "table", "101"},
		{"ip", "rule", "add", "fwmark", "0x11", "lookup", "101", "priority", "1101"},
		{"sysctl", "-w", "net.ipv4.ip_forward=1"},
	}
	for _, c := range commands {
		if out, code := run(c[0], c[1:]...); code != 0 {
			t.Fatalf("%v: %s", c, out)
		}
	}
	apply := func() {
		t.Helper()
		script, _ := Compile()
		if out, code := S.Run(5*time.Second, script, "nft", "-f", "-"); code != 0 {
			t.Fatalf("compile: %s\n%s", out, script)
		}
	}
	apply()
	probe := `table inet pin_probe {
 chain foreign_bits { type filter hook prerouting priority -151; policy accept; iifname "wg_server" ct mark set ct mark | 0x80000001; }
	 chain count { type filter hook forward priority 10; policy accept;
  udp sport 41001 meta mark 0x14 counter comment "old_direct"
  udp sport 41001 meta mark 0x11 counter comment "old_moved"
  udp sport 41003 ip daddr {198.51.100.11,203.0.113.25} udp dport 9100-9105 oifname "out1" counter comment "service_vpn"
  udp sport 41003 ip daddr 198.51.100.11 udp dport 9106 oifname "out0" counter comment "other_port"
  udp sport 41003 ip daddr 198.51.100.12 udp dport 9100 oifname "out0" counter comment "other_direct"
  udp sport {41004,41005} ip saddr 10.253.0.2 ip daddr 198.51.100.42 oifname "out1" counter comment "discord_pc1"
  udp sport {41004,41005} ip saddr 10.253.0.3 ip daddr 198.51.100.42 oifname "out0" counter comment "discord_pc2"
  udp sport {41004,41005} ip saddr 10.253.0.2 ip daddr 198.51.100.43 oifname "out0" counter comment "other_pc1"
  udp sport 41002 meta mark 0x11 counter comment "new_vpn"
  udp sport {41001,41002} ct mark & 0xff00ffff != 0x80000001 counter comment "foreign_bits_lost"
 }
}
`
	if out, code := S.Run(time.Second, probe, "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	python := `import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.253.0.2',41001))
s.sendto(b'first',('198.51.100.5',9000));print('sent',flush=True)
sys.stdin.readline()
s.sendto(b'same flow',('198.51.100.5',9000))
n=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);n.bind(('10.253.0.2',41002));n.sendto(b'new flow',('198.51.100.5',9000))
`
	sender := exec.Command("nsenter", "-t", pid, "-n", "python3", "-u", "-c", python)
	stdin, err := sender.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := sender.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = sender.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { sender.Process.Kill(); sender.Wait() }()
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(stdout).ReadString('\n'); ready <- line }()
	select {
	case line := <-ready:
		if strings.TrimSpace(line) != "sent" {
			t.Fatal("client did not send first packet")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client timeout")
	}
	// Дожидаемся первого пакета в цепочке forward, затем меняем политику.
	readCounters := func() map[string]float64 {
		out, code := run("nft", "-j", "list", "table", "inet", "pin_probe")
		if code != 0 {
			t.Fatal(out)
		}
		var doc struct {
			Nftables []struct {
				Rule *struct {
					Comment string
					Expr    []map[string]any
				}
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		counts := map[string]float64{}
		for _, v := range doc.Nftables {
			if v.Rule != nil {
				for _, expr := range v.Rule.Expr {
					if c, ok := expr["counter"].(map[string]any); ok {
						counts[v.Rule.Comment], _ = c["packets"].(float64)
					}
				}
			}
		}
		return counts
	}
	for i := 0; i < 100 && readCounters()["old_direct"] < 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if readCounters()["old_direct"] != 1 {
		t.Fatal("first UDP packet did not use direct")
	}
	rt.Profiles[0].Rules[0].Exit = "meduza"
	apply()
	io.WriteString(stdin, "continue\n")
	stdin.Close()
	for i := 0; i < 100 && readCounters()["new_vpn"] < 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	c := readCounters()
	if c["old_direct"] != 2 || c["old_moved"] != 0 || c["new_vpn"] != 1 || c["foreign_bits_lost"] != 0 {
		t.Fatalf("flow pinning failed: %v", c)
	}
	mod("meduza").(*flowTestExit).setSt(2, false, "down", "")
	apply()
	// То же UDP-соединение к отказавшему VPN должно блокироваться до следующей цепочки.
	out, code := run("nsenter", "-t", pid, "-n", "python3", "-c", `import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.253.0.2',41002));s.sendto(b'failed exit',('198.51.100.5',9000))`)
	if code != 0 {
		t.Fatal(out)
	}
	time.Sleep(150 * time.Millisecond)
	if readCounters()["new_vpn"] != 1 {
		t.Fatal("pinned flow passed forward after exit failure")
	}
	// A watched DNS answer and a static network share the application's port
	// scope. Check the actual forwarding interface for hits and misses.
	mod("meduza").(*flowTestExit).setSt(0, true, "up", "")
	oldDNS := routingDNS
	defer func() { routingDNS = oldDNS }()
	routingDNS = newDNSEngine(func(q []byte) ([]byte, error) {
		return dnsTestResponse(q, dnsTestA("cdn.voice.test", "198.51.100.11", 60)), nil
	})
	rt.Services = map[string]routeService{"voice": {Name: "Voice", Domains: []string{"voice.test"}, Addresses: []string{"203.0.113.0/24"}, Ports: []string{"udp:9100-9105"}}}
	rt.Profiles[0].Rules = []Rule{{ID: "chat", Match: "service:voice", Exit: "meduza"}, {ID: "last", Last: true, Exit: "direct"}}
	routingDNS.watchServices(rt)
	q, _ := dnsRequest("cdn.voice.test")
	reply, err := dnsQuestion(routingDNS.serve(q, func() error { apply(); return nil }), true)
	if err != nil || len(reply.Answers) != 1 {
		t.Fatal("missing response", err)
	}
	out, code = run("nsenter", "-t", pid, "-n", "python3", "-c", `import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('10.253.0.2',41003))
for dst in [('198.51.100.11',9100),('203.0.113.25',9105),('198.51.100.11',9106),('198.51.100.12',9100)]:
    s.sendto(b'voice',dst)`)
	if code != 0 {
		t.Fatal(out)
	}
	for i := 0; i < 100; i++ {
		c = readCounters()
		if c["service_vpn"]+c["other_direct"]+c["other_port"] >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c["service_vpn"] != 2 || c["other_direct"] != 1 || c["other_port"] != 1 {
		t.Fatalf("wrong application egress: %v", c)
	}

	// Same profile, same destination and ports, two client addresses. Only
	// the first client should use the personal exit, both on WG and LAN.
	kernelCommand(t, "nsenter", "-t", pid, "-n", "ip", "addr", "add", "10.253.0.3/24", "dev", "client0")
	wgMod.d.Clients = append(wgMod.d.Clients, &WgClient{IP: "10.253.0.3"})
	rt.Profiles[0].Rules = []Rule{{ID: "all", Last: true, Exit: "direct"}}
	rt.Services = serviceTemplates()
	var discord string
	for id, s := range rt.Services {
		if s.Name == "Discord" {
			discord = id
		}
	}
	if discord == "" {
		t.Fatal("missing Discord template")
	}
	rt.Overrides = map[string][]Rule{"10.253.0.2": {{ID: "chat", Match: "service:" + discord, Exit: "meduza"}}}
	routingDNS = newDNSEngine(func(q []byte) ([]byte, error) {
		return dnsTestResponse(q, dnsTestA("gateway.discord.gg", "198.51.100.42", 60)), nil
	})
	routingDNS.watchServices(rt)
	for mode, port := range []string{"41004", "41005"} {
		if mode == 1 {
			gatewayConfig.values["modules.wg"] = "false"
			gatewayConfig.values[ingressConfigKey] = `[{"interface":"wg_server","role":"lan","sources":["10.253.0.0/24"]}]`
			rt.Clients = map[string]string{"10.253.0.2": "p1", "10.253.0.3": "p1"}
		}
		q, _ = dnsRequest("gateway.discord.gg")
		reply, err = dnsQuestion(routingDNS.serve(q, func() error { apply(); return nil }), true)
		if err != nil || len(reply.Answers) != 1 {
			t.Fatal("missing Discord DNS response", err)
		}
		out, code = run("nsenter", "-t", pid, "-n", "python3", "-c", `import socket,sys
for source in ['10.253.0.2','10.253.0.3']:
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((source,int(sys.argv[1])))
        sock.sendto(b'discord',('198.51.100.42',443))
        if source=='10.253.0.2':
            sock.sendto(b'other',('198.51.100.43',443))`, port)
		if code != 0 {
			t.Fatal(out)
		}
		want := float64(mode + 1)
		for i := 0; i < 100; i++ {
			c = readCounters()
			if c["discord_pc1"] == want && c["discord_pc2"] == want && c["other_pc1"] == want {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if c["discord_pc1"] != want || c["discord_pc2"] != want || c["other_pc1"] != want {
			t.Fatalf("personal policy isolation, LAN=%t: %v", mode == 1, c)
		}
	}
}

func TestVPNForwardChecksActualEgress(t *testing.T) {
	setup(t)
	for _, pin := range []string{"false", "true"} {
		if err := setCfg("net.pinFlows", pin); err != nil {
			t.Fatal(err)
		}
		script, _ := Compile()
		for _, id := range []string{"awg", "meduza"} {
			exit := mod(id).Exit()
			want := fmt.Sprintf("iifname %q meta mark 0x%x oifname != %q counter drop", wgMod.iface(), exit.Mark, exit.Iface)
			if !strings.Contains(script, want) {
				t.Fatalf("missing VPN egress guard with pinning=%s: %s", pin, want)
			}
		}
	}
}

func TestCompileUsesOneEgressStatusSnapshot(t *testing.T) {
	oldMods, oldDir, oldSim, oldSys, oldCfg := Mods, DataDir, Sim, S, gatewayConfig.values
	t.Cleanup(func() { Mods, DataDir, Sim, S, gatewayConfig.values = oldMods, oldDir, oldSim, oldSys, oldCfg })
	DataDir, Sim, S = t.TempDir(), true, newSim()
	gatewayConfig.values = map[string]string{"net.pinFlows": "true", "net.wan": "out0"}
	primary := &changingExitStatus{flowTestExit: flowTestExit{id: "meduza", iface: "out1", mark: 0x11, table: 101}}
	Mods = []Module{primary}
	model := Routes{Profiles: []Profile{{ID: "test", Rules: []Rule{
		{ID: "first", Exit: "meduza", Match: "192.0.2.1"},
		{ID: "default", Exit: "meduza", Last: true},
	}}}}
	reg := routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}
	peers := []WgClient{{IP: "10.253.0.2"}}

	first := compileRouteModel(reg, model, peers)
	const pinnedDrop = `meta mark 0x11 counter drop comment "pinned exit unavailable"`
	hasPrimaryRoute := func(args []string) bool {
		return slices.Equal(args, []string{"route", "replace", "default", "dev", "out1", "table", "101"})
	}
	for _, rule := range []string{"test_first", "test_default"} {
		if !strings.Contains(first.nft, `meta mark set 0x11 ct mark set (ct mark & 0xff00ffff) | 0x110000 return comment "`+rule+`"`) {
			t.Fatalf("rule %s did not use the first availability reading", rule)
		}
	}
	if primary.reads != 1 || strings.Contains(first.nft, pinnedDrop) || !slices.ContainsFunc(first.afterNFT, hasPrimaryRoute) {
		t.Fatalf("forward guard or table setup disagrees with the selected exit: %v", first.afterNFT)
	}

	second := compileRouteModel(reg, model, peers)
	if primary.reads != 2 || !strings.Contains(second.nft, pinnedDrop) || slices.ContainsFunc(second.afterNFT, hasPrimaryRoute) {
		t.Fatalf("next compilation did not observe the exit failure: %v", second.afterNFT)
	}
	if !strings.Contains(second.nft, `meta mark set 0x1f ct mark set (ct mark & 0xff00ffff) | 0x1f0000 return comment "test_default"`) {
		t.Fatal("new flows are not blocked when the primary exits")
	}
}
