package support

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProbeRouteValidation(t *testing.T) {
	for _, via := range []string{"0:eth0", "1:lo", "loopback", "-1:no", "direct ", "0x14", "999999:invalid"} {
		if _, err := resolveProbeRoute(via); !errors.Is(err, ErrProbeInterface) {
			t.Fatal(via, err)
		}
	}
	for _, o := range []DirectOptions{
		{Mode: "http", Hours: 1, Digest: strings.Repeat("12", 32), ReplyVia: "direct"},
		{Mode: "probe", Bind: "192.168.11.6", External: "203.0.113.8", ReplyVia: "direct"},
		{Mode: "probe", Port: 38473, ReplyVia: "invalid"},
	} {
		if s, _, err := StartDirect(o, func(context.Context) ([]byte, error) { return nil, nil }, func(string) {}); err == nil {
			s.Close()
			t.Fatal("ignored invalid route")
		}
	}
	for _, via := range []string{"", "direct"} {
		r, err := resolveProbeRoute(via)
		if err != nil || !r.valid() || r.direct != (via == "direct") || r.index != 0 {
			t.Fatal(via, err)
		}
	}
}

// Run with VPNGUARD_NETNS_TEST=1 under unshare -Urn. No traffic can
// leave these namespaces. A second routing table discards unmarked replies.
func TestProbeReplyIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires a fresh network namespace")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	devices, err := net.Interfaces()
	if err != nil || self == "" || self == host || len(devices) != 1 || devices[0].Name != "lo" {
		t.Fatal("requires a fresh isolated namespace")
	}
	cmd := func(args ...string) {
		t.Helper()
		if data, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, data)
		}
	}
	peer := exec.Command("unshare", "--net", "sleep", "45")
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { peer.Process.Kill(); peer.Wait() }()
	pid := strconv.Itoa(peer.Process.Pid)
	for i := 0; ; i++ {
		other, _ := os.Readlink("/proc/" + pid + "/ns/net")
		if other != "" && other != self {
			break
		}
		if i >= 100 {
			t.Fatal("peer namespace did not start")
		}
		time.Sleep(time.Millisecond * 10)
	}
	enter := []string{"nsenter", "-t", pid, "-n"}
	cmd("ip", "link", "set", "lo", "up")
	for _, pair := range [][3]string{{"uplink", "client", "192.0.2."}, {"other", "second", "198.51.100."}} {
		cmd("ip", "link", "add", pair[0], "type", "veth", "peer", "name", pair[1])
		cmd("ip", "link", "set", pair[1], "netns", pid)
		cmd("ip", "addr", "add", pair[2]+"1/24", "dev", pair[0])
		cmd("ip", "link", "set", pair[0], "up")
		cmd(append(enter, "ip", "addr", "add", pair[2]+"2/24", "dev", pair[1])...)
		cmd(append(enter, "ip", "link", "set", pair[1], "up")...)
	}
	var id string
	for _, dev := range ProbeInterfaces() {
		if dev.Name == "uplink" && len(dev.IPv4) == 1 && dev.IPv4[0] == "192.0.2.1" {
			id = dev.ID
		}
	}
	if id == "" {
		t.Fatal("missing interface")
	}
	// Test reverse routing separately from reverse path validation.
	for _, name := range []string{"all", "uplink", "other"} {
		cmd("sysctl", "-qw", "net.ipv4.conf."+name+".rp_filter=0")
	}
	cmd("ip", "rule", "add", "pref", "1200", "fwmark", "0x14", "lookup", "main")
	cmd("ip", "route", "add", "blackhole", "192.0.2.2/32", "table", "101")
	cmd("ip", "rule", "add", "pref", "1300", "lookup", "101")
	open := func(via string) *Session {
		t.Helper()
		s, info, err := StartDirect(DirectOptions{Mode: "probe", Port: 38473, ReplyVia: via}, nil, func(string) {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if info.ReplyVia != via {
			t.Fatal(info)
		}
		return s
	}
	check := func(ip string, want bool) {
		t.Helper()
		args := append(enter, "curl", "-q", "--noproxy", "*", "-fsS", "--max-time", "2", "http://"+ip+":38473/")
		data, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if (want && (err != nil || !strings.Contains(string(data), "Шлюз доступен"))) || (!want && err == nil) {
			t.Fatalf("peer to %s, expected success %v, got %v %s", ip, want, err, data)
		}
	}
	auto := open("")
	check("192.0.2.1", false)
	check("198.51.100.1", true)
	auto.Close()
	direct := open("direct")
	check("192.0.2.1", true)
	check("198.51.100.1", true)
	direct.Close()
	pinned := open(id)
	check("192.0.2.1", true)
	check("198.51.100.1", false)
	if via, tcp, http := pinned.ProbeStatus(); !strings.Contains(via, "uplink") || tcp != 1 || http != 1 {
		t.Fatal(via, tcp, http)
	}
	cmd("ip", "link", "set", "uplink", "down")
	select {
	case <-pinned.Done():
	case <-time.After(4 * time.Second):
		t.Fatal("link loss did not close probe")
	}
	if _, err := resolveProbeRoute(id); err == nil {
		t.Fatal("accepted a down interface")
	}
	t.Log("verified unmarked failure, direct replies, interface isolation, counters and shutdown on link loss")
}
