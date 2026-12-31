package support

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProbeRouteValidation(t *testing.T) {
	for _, via := range []string{"0:eth0", "1:lo", "loopback", "-1:no", "direct ", "0x14", "999999:invalid"} {
		if _, err := resolveReplyRoute(via); !errors.Is(err, ErrReplyInterface) {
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
		r, err := resolveReplyRoute(via)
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
	t.Run("protected", func(t *testing.T) { checkProtectedRoutes(t, cmd, enter, id) })
	pinned := open(id)
	check("192.0.2.1", true)
	check("198.51.100.1", false)
	if via, tcp, http := pinned.ReplyStatus(); !strings.Contains(via, "uplink") || tcp != 1 || http != 1 {
		t.Fatal(via, tcp, http)
	}
	cmd("ip", "link", "set", "uplink", "down")
	select {
	case <-pinned.Done():
	case <-time.After(4 * time.Second):
		t.Fatal("link loss did not close probe")
	}
	if _, err := resolveReplyRoute(id); err == nil {
		t.Fatal("accepted a down interface")
	}
	t.Log("verified unmarked failure, direct replies, interface isolation, counters and shutdown on link loss")
}

// Route the peer's public test address to a private gateway IP, as after
// DNAT. The same blackhole above still discards replies without the mark.
func checkProtectedRoutes(t *testing.T, cmd func(...string), enter []string, id string) {
	const bind = "10.77.0.1"
	const external = "203.0.113.8"
	cmd("ip", "addr", "add", bind+"/32", "dev", "uplink")
	cmd("ip", "addr", "add", "10.88.0.1/32", "dev", "other")
	cmd(append(enter, "ip", "route", "add", bind+"/32", "via", "192.0.2.1", "dev", "client")...)
	dir := t.TempDir()
	write := func(name, value string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	report := func(context.Context) ([]byte, error) { return []byte("safe"), nil }
	audit := func(string) {}
	token := strings.Repeat("b", 64)
	opts := DirectOptions{Mode: "https", Bind: bind, External: external, Hours: 1, Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(token))), ReplyVia: id}
	bad := opts
	bad.Bind = "10.88.0.1"
	if s, _, err := StartDirect(bad, report, audit); !errors.Is(err, ErrReplyInterface) {
		if s != nil {
			s.Close()
		}
		t.Fatal("mismatched interface and address", err)
	}
	for _, via := range []string{"direct", id} {
		opts.ReplyVia = via
		target := external
		if via == id {
			opts.External = ""
			target = bind
		}
		s, info, err := StartDirect(opts, report, audit)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if addr, ssh := s.Endpoints(); addr != bind+":38473" || ssh != "" || info.ReplyVia != via || info.HTTPS != target+":38473" || info.LocalTarget != (opts.External == "") {
			t.Fatal("HTTPS binding")
		}
		crt := write("server.crt", info.Certificate)
		get := func(path, bearer, want string) {
			t.Helper()
			args := append(enter, "curl", "-q", "--noproxy", "*", "-sS", "--max-time", "3", "--cacert", crt, "--connect-to", target+":38473:"+bind+":38473", "-w", "%{http_code}")
			if bearer != "" {
				args = append(args, "-H", "Authorization: Bearer "+bearer)
			}
			data, err := exec.Command(args[0], append(args[1:], "https://"+target+":38473"+path)...).CombinedOutput()
			if err != nil || !strings.HasSuffix(string(data), want) || (want != "safe200" && strings.Contains(string(data), "safe")) {
				t.Fatalf("HTTPS %s: %v %q", path, err, data)
			}
		}
		get(Path, "", "401")
		get("/", token, "404")
		get(Path, token, "safe200")
		if _, tcp, reports := s.ReplyStatus(); tcp != 3 || reports != 1 {
			t.Fatal("HTTPS counters", tcp, reports)
		}
		s.Close()
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, via := range []string{"direct", id} {
		opts := DirectOptions{Mode: "sealed", Hours: 1, Bind: bind, ReplyVia: via, Operator: base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())}
		if via == id {
			bad := opts
			bad.Bind = "10.88.0.1"
			if wrong, _, err := StartDirect(bad, report, audit); !errors.Is(err, ErrReplyInterface) {
				if wrong != nil {
					wrong.Close()
				}
				t.Fatal("wrong HTTP interface accepted", err)
			}
		}
		s, info, err := StartDirect(opts, report, audit)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if info.ReplyVia != via || !info.LocalTarget || info.CheckURL != "" || info.Sealed != bind+":38473" {
			t.Fatal("HTTP binding")
		}
		get := func(path, auth, want string) []byte {
			t.Helper()
			args := append(enter, "curl", "-q", "--noproxy", "*", "-sS", "--max-time", "3", "-w", "%{http_code}")
			if auth != "" {
				args = append(args, "-H", "Authorization: "+auth)
			}
			data, err := exec.Command(args[0], append(args[1:], "http://"+bind+":38473"+path)...).CombinedOutput()
			if err != nil || !strings.HasSuffix(string(data), want) {
				t.Fatal("HTTP", path, err, len(data))
			}
			return data[:len(data)-3]
		}
		get("/", "", "200")
		get(Path, "", "401")
		keys := operatorKeysForTest(t, private, info.ServerKey)
		signed, aad := signedRequestForTest(keys, time.Now().Unix())
		raw := get(Path, signed, "200")
		block, err := aes.NewCipher(keys[32:])
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil || len(raw) < 12 {
			t.Fatal("invalid encrypted response", err)
		}
		plain, err := gcm.Open(nil, raw[:12], raw[12:], aad)
		if err != nil || string(plain) != "safe" {
			t.Fatal("decrypt", err)
		}
		if _, tcp, reports := s.ReplyStatus(); tcp != 3 || reports != 1 {
			t.Fatal("HTTP counters", tcp, reports)
		}
		s.Close()
	}
	key := filepath.Join(dir, "operator")
	for _, file := range []string{key, key + "-wrong"} {
		cmd("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", file)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	for _, via := range []string{"direct", id} {
		opts := DirectOptions{Mode: "ssh", Bind: bind, External: external, Hours: 1, Operator: strings.TrimSpace(string(pub)), ReplyVia: via}
		s, info, err := StartDirect(opts, report, audit)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if addr, ssh := s.Endpoints(); addr != "" || ssh != bind+":38474" || info.ReplyVia != via {
			t.Fatal("SSH binding")
		}
		known := write("known", "["+bind+"]:38474 "+info.HostKey+"\n")
		call := func(identity, command string, ok bool) {
			t.Helper()
			args := append(enter, "ssh", "-F", "/dev/null", "-T", "-p", "38474", "-o", "ConnectTimeout=3", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+known, "-i", identity, "diagnostics@"+bind, command)
			data, err := exec.Command(args[0], args[1:]...).CombinedOutput()
			if ok != (err == nil) || ok != (string(data) == "safe") {
				t.Fatalf("SSH %s: %v %s", command, err, data)
			}
		}
		call(key+"-wrong", "report", false)
		call(key, "shell", false)
		call(key, "report", true)
		if _, tcp, reports := s.ReplyStatus(); tcp != 3 || reports != 1 {
			t.Fatal("SSH counters", tcp, reports)
		}
		s.Close()
	}
	t.Log("verified encrypted HTTP, HTTPS and SSH over marked and device-bound sockets with report authentication")
}
