package support

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLinuxLoginPolicy(t *testing.T) {
	for _, v := range []string{"", "root", "admin\nAllowUsers *", "*", "-bad", "foo,bar", "a@b", " user"} {
		if validLogin(v) {
			t.Fatal("unexpected account", v)
		}
	}
	for _, mutate := range []func(*DirectOptions){
		func(o *DirectOptions) { o.Hours = 6 }, func(o *DirectOptions) { o.Operator = "key" }, func(o *DirectOptions) { o.Digest = "hashed" }, func(o *DirectOptions) { o.Login = "" }, func(o *DirectOptions) { o.Mode = "http" },
	} {
		o := DirectOptions{Mode: "openssh", Login: "test", Hours: 1, Bind: "192.168.50.10"}
		mutate(&o)
		_, _, e := StartDirect(o, func(context.Context) ([]byte, error) { return nil, nil }, func(string) {})
		if e == nil {
			t.Fatal("bad options admitted")
		}
	}
}
func TestLoginConfig(t *testing.T) {
	if _, e := os.Stat("/usr/sbin/sshd"); e != nil {
		t.Skip("openssh-server not installed")
	}
	d := t.TempDir()
	host := filepath.Join(d, "host")
	if e := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host).Run(); e != nil {
		t.Fatal(e)
	}
	cfg := filepath.Join(d, "sshd_config")
	raw := "HostKey " + host + "\n" + strings.ReplaceAll(loginConfig("testvg"), "Include /etc/ssh/sshd_config", "UseDNS no")
	if e := os.WriteFile(cfg, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"testvg", "other", "root"} {
		out, e := exec.Command("/usr/sbin/sshd", "-T", "-f", cfg, "-C", "user="+name+",host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=38474").CombinedOutput()
		if e != nil {
			t.Fatalf("%v %s", e, out)
		}
		if !keyOnly(string(out)) || strings.Contains(string(out), "denyusers *") != (name != "testvg") || keyOnly(string(out)+"\npasswordauthentication yes\n") {
			t.Fatal("unexpected effective config", name)
		}
	}
}

// Only on a disposable Linux runner. Both test accounts have the same
// authorized key. The listener itself is always bound to loopback.
func TestHostedOpenSSH(t *testing.T) {
	key := os.Getenv("VG200_HOSTED_KEY")
	if key == "" || os.Geteuid() != 0 {
		t.Skip("opt-in disposable runner")
	}
	ip := netip.MustParseAddr("192.168.10.5")
	s, info, e := startDirect(DirectOptions{Mode: "openssh", Bind: ip.String(), Login: "vgtestlogin", Hours: 1}, func(context.Context) ([]byte, error) { return nil, nil }, func(v string) { t.Log(v) },
		func() map[netip.Addr]int { return map[netip.Addr]int{ip: 4} }, func(_, addr string) (net.Listener, error) {
			if addr != "192.168.10.5:38474" {
				t.Fatal(addr)
			}
			return net.Listen("tcp4", "127.0.0.1:0")
		})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	_, addr := s.Endpoints()
	_, port, _ := net.SplitHostPort(addr)
	dir := t.TempDir()
	known := filepath.Join(dir, "known")
	if e = os.WriteFile(known, []byte("[127.0.0.1]:"+port+" "+info.HostKey+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	opts := []string{"-F", "/dev/null", "-o", "Port=" + port, "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + known, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-i", key}
	cmd := func(name string, args ...string) *exec.Cmd {
		return exec.CommandContext(t.Context(), name, append(opts, args...)...)
	}
	if b, e := cmd("ssh", "vgtestlogin@127.0.0.1", "id -un").CombinedOutput(); e != nil || strings.TrimSpace(string(b)) != "vgtestlogin" {
		t.Fatalf("login %v %s", e, b)
	}
	if b, e := cmd("ssh", "vgtestother@127.0.0.1", "id -un").CombinedOutput(); e == nil || !strings.Contains(string(b), "Permission denied") {
		t.Fatalf("other login %v %s", e, b)
	}
	sftp := cmd("sftp", "-b", "-", "vgtestlogin@127.0.0.1")
	sftp.Stdin = strings.NewReader("put " + known + " trial.txt\nget trial.txt " + dir + "/roundtrip\nrm trial.txt\n")
	if b, e := sftp.CombinedOutput(); e != nil {
		t.Fatalf("sftp %v %s", e, b)
	}
	got, e := os.ReadFile(filepath.Join(dir, "roundtrip"))
	if e != nil || !strings.Contains(string(got), info.HostKey) {
		t.Fatal("sftp mismatch")
	}
	shell := cmd("ssh", "-tt", "vgtestlogin@127.0.0.1", "test -t 0 && printf READY && sleep 20")
	pipe, e := shell.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = shell.Start(); e != nil {
		t.Fatal(e)
	}
	defer shell.Process.Kill()
	var data [64]byte
	if n, e := pipe.Read(data[:]); e != nil || !strings.Contains(string(data[:n]), "READY") {
		t.Fatalf("terminal: %s %v", data[:n], e)
	}
	s.Close()
	done := make(chan error, 1)
	go func() { done <- shell.Wait() }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("shell still connected")
	}
	if conn, e := net.DialTimeout("tcp", addr, 300*time.Millisecond); e == nil {
		conn.Close()
		t.Fatal("listener still active")
	}
}
