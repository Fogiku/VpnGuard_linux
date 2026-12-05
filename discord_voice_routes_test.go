package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Use real nftables, conntrack and clients in a disposable kernel namespace.
type voiceTestDNS struct{ realSys }

func (voiceTestDNS) Resolve(name string) []string {
	if name == "discord.media" {
		return []string{"203.0.113.8"}
	}
	return nil
}

func TestDiscordVoicePolicyKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated network namespace")
	}
	oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt, oldDNS := S, Sim, DataDir, cfgMap, Mods, wgMod.d, rt, routingDNS
	t.Cleanup(func() {
		S, Sim, DataDir, cfgMap, Mods, wgMod.d, rt, routingDNS = oldS, oldSim, oldData, oldCfg, oldMods, oldWg, oldRt, oldDNS
	})
	S, Sim, DataDir, routingDNS = voiceTestDNS{}, false, t.TempDir(), nil
	cfgMap = map[string]string{"net.pinFlows": "true", "wg.subnet": "10.99.0", "net.wan": "lo"}
	Mods = nil
	for _, m := range []*flowTestExit{{id: "direct", iface: "lo", mark: 0x14}, {id: "zapret", iface: "lo", mark: 0x13}, {id: "meduza", iface: "lo", mark: 0x11, table: 101}, {id: "block", mark: 0x1f}} {
		m.setSt(0, true, "up", "")
		Mods = append(Mods, m)
	}
	wgMod.d = wgData{Priv: "loaded", Clients: []*WgClient{{IP: "10.99.0.2"}, {IP: "10.99.0.3"}}}
	voice := Rule{ID: "rtc", Match: discordVoiceToken, Exit: "zapret"}
	fallback := Rule{ID: "default", Exit: "meduza", Last: true}
	rt = Routes{Profiles: []Profile{{ID: "p", Name: "voice", Rules: []Rule{{ID: "deny", Match: "203.0.113.10", Exit: "block"}, voice, fallback}}}, Overrides: map[string][]Rule{"10.99.0.3": {{ID: "ov", Match: discordVoiceToken, Exit: "direct"}}}}
	client := kernelNamespace(t)
	kernelCommand(t, "ip", "link", "set", "lo", "up")
	kernelCommand(t, "ip", "link", "add", "wg_server", "type", "veth", "peer", "name", "testclient")
	kernelCommand(t, "ip", "link", "set", "testclient", "netns", client)
	kernelCommand(t, "ip", "addr", "add", "10.99.0.1/24", "dev", "wg_server")
	kernelCommand(t, "ip", "link", "set", "wg_server", "up")
	for _, host := range []string{"203.0.113.8", "203.0.113.9", "203.0.113.10"} {
		kernelCommand(t, "ip", "addr", "add", host+"/32", "dev", "lo")
	}
	for _, ip := range []string{"10.99.0.2", "10.99.0.3"} {
		kernelCommand(t, "nsenter", "-t", client, "-n", "ip", "addr", "add", ip+"/24", "dev", "testclient")
	}
	kernelCommand(t, "nsenter", "-t", client, "-n", "ip", "link", "set", "testclient", "up")
	kernelCommand(t, "nsenter", "-t", client, "-n", "ip", "route", "add", "default", "via", "10.99.0.1")
	apply := func() {
		t.Helper()
		s, _ := Compile()
		if out, code := S.Run(4*time.Second, s, "nft", "-f", "-"); code != 0 {
			t.Fatal(out)
		}
	}
	apply()
	// Expose the inbound mark to the test receiver via IP_RECVTOS.
	kernelCommand(t, "nft", "add", "table", "ip", "observe")
	kernelCommand(t, "nft", "add", "chain", "ip", "observe", "input", "{ type filter hook input priority filter; policy accept; }")
	for _, mark := range []int{0x11, 0x13, 0x14, 0x1f} {
		kernelCommand(t, "nft", "add", "rule", "ip", "observe", "input", "meta", "mark", fmt.Sprint(mark), "ip", "dscp", "set", fmt.Sprint(mark))
	}
	for _, mark := range []int{0x11, 0x13, 0x14} {
		kernelCommand(t, "nft", "add", "rule", "ip", "observe", "input", "tcp", "dport", "2053", "meta", "mark", fmt.Sprint(mark), "counter", "comment", fmt.Sprintf("tcp%d", mark))
	}
	tcpCount := func(mark int) int {
		t.Helper()
		out, code := run("nft", "list", "chain", "ip", "observe", "input")
		match := regexp.MustCompile(fmt.Sprintf(`counter packets ([0-9]+) bytes [0-9]+ comment "tcp%d"`, mark)).FindStringSubmatch(out)
		if code != 0 || len(match) != 2 {
			t.Fatal(out)
		}
		n, _ := strconv.Atoi(match[1])
		return n
	}
	_, ready := kernelPython(t, fmt.Sprint(os.Getpid()), `import socket,threading,struct
def listen_tcp():
 s=socket.socket();s.bind(("203.0.113.8",2053));s.listen()
 while True:
  c,_=s.accept();c.sendall(b"ok");c.close()
threading.Thread(target=listen_tcp,daemon=True).start()
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setsockopt(socket.IPPROTO_IP,socket.IP_RECVTOS,1);s.bind(("",19306));print("ready",flush=True)
while True:
 data,meta,_,peer=s.recvmsg(512,128)
 s.sendto(bytes([next(v[0]>>2 for lev,opt,v in meta if opt==socket.IP_TOS)]),peer)
`)
	if ready() != "ready" {
		t.Fatal("server")
	}
	in, line := kernelPython(t, client, `import socket,sys,struct
sockets={}
for command in sys.stdin:
 op,src,dst,key=command.split()
 if op=="ctrl":
  with socket.create_connection(("203.0.113.8",2053),timeout=2,source_address=(src,0)) as c: print(c.recv(2).decode(),flush=True)
  continue
 if key not in sockets:
  s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((src,0));s.settimeout(.35);sockets[key]=s
 s=sockets[key];data=struct.pack("!HHI",1,70,7)+bytes(66)
 if op=="bad":data=data[:-1]+b"x"
 if op=="media":data=b"later"
 s.sendto(data,(dst,19306))
 try: print(s.recv(16)[0],flush=True)
 except socket.timeout:print("drop",flush=True)
`)
	check := func(cmd, want string) {
		t.Helper()
		fmt.Fprintln(in, cmd)
		if got := line(); got != want {
			t.Fatalf("%s: got %s want %s", cmd, got, want)
		}
	}
	control := func(ip string, mark int) {
		t.Helper()
		before := tcpCount(mark)
		check("ctrl "+ip+" - -", "ok")
		if tcpCount(mark) <= before {
			t.Fatalf("TCP from %s did not use mark %d", ip, mark)
		}
	}
	check("open 10.99.0.2 203.0.113.9 before", "drop")
	control("10.99.0.2", 19)
	check("bad 10.99.0.2 203.0.113.9 malformed", "17")
	check("open 10.99.0.3 203.0.113.9 unrelated", "drop")
	check("open 10.99.0.2 203.0.113.9 call", "19")
	check("media 10.99.0.2 203.0.113.9 call", "19")
	check("open 10.99.0.2 203.0.113.10 deny", "31")
	control("10.99.0.3", 20)
	check("open 10.99.0.3 203.0.113.9 peer", "20")
	rt.Profiles[0].Rules[1].Exit = "meduza"
	apply()
	check("media 10.99.0.2 203.0.113.9 call", "drop")
	control("10.99.0.2", 17)
	check("open 10.99.0.2 203.0.113.9 rejoin", "17")
	cfgMap["net.pinFlows"] = "false"
	rt.Profiles[0].Rules[1].Exit = "zapret"
	apply()
	control("10.99.0.2", 19)
	check("open 10.99.0.2 203.0.113.9 unpinned", "19")
	check("media 10.99.0.2 203.0.113.9 unpinned", "19")
	rt.Profiles[0].Rules[2].Exit = "block"
	apply()
	control("10.99.0.2", 19)
	check("open 10.99.0.2 203.0.113.9 locked", "31")
	if err := recordVoiceLabel(); err != nil {
		t.Fatal(err)
	}
	rt.Profiles[0].Rules = []Rule{fallback}
	rt.Overrides = nil
	apply()
	check("media 10.99.0.2 203.0.113.9 unpinned", "drop")
	check("open 10.99.0.2 203.0.113.9 normal", "17")
}

func TestDiscordVoiceExplicitSelector(t *testing.T) {
	for _, r := range []Rule{{Match: "discord.media"}, {Match: "service:discord-voice, tcp:443"}, {Match: "service:discord-voice", Last: true}} {
		if discordRule(r) {
			t.Fatal(r)
		}
	}
	if !discordRule(Rule{Preset: "discord"}) || !discordRule(Rule{Match: "DISCORD.COM, SERVICE:DISCORD-VOICE"}) {
		t.Fatal("missing explicit matcher")
	}
	if _, _, err := parseMatch(discordVoiceToken, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(matchText(Rule{Preset: "yt"}), discordVoiceToken) {
		t.Fatal("existing preset semantics changed")
	}
}
