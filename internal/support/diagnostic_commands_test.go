package support

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testDiagnosticListener(t *testing.T, o DirectOptions) (*Session, PublicInfo) {
	t.Helper()
	ip := netip.MustParseAddr("192.168.10.5")
	o.Bind = ip.String()
	s, info, err := startDirect(o, func(context.Context) ([]byte, error) { return []byte("{}"), nil }, func(string) {},
		func() map[netip.Addr]int { return map[netip.Addr]int{ip: 4} },
		func(string, string) (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, info
}

func TestDirectSSHCommands(t *testing.T) {
	for _, name := range []string{"dns-check", "core-debug"} {
		t.Run(name, func(t *testing.T) { checkSSHCommand(t, name) })
	}
}
func checkSSHCommand(t *testing.T, command string) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, active := range []bool{false, true} {
		var calls atomic.Int32
		handler := func(ctx context.Context, name string) (any, error) { calls.Add(1); return name, nil }
		access := DiagnosticsAccess{Read: handler}
		if active {
			access.Check = handler
		}
		s, info := testDiagnosticListener(t, DirectOptions{Mode: "ssh", Operator: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), Hours: 1, Access: access})
		if slices.Contains(info.DiagnosticCommands, "refresh") != active {
			t.Fatal("wrong permission list")
		}
		_, addr := s.Endpoints()
		host, _, _, _, err := ssh.ParseAuthorizedKey([]byte(info.HostKey))
		if err != nil {
			t.Fatal(err)
		}
		call := func(cmd string, want bool) {
			t.Helper()
			client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "diagnostics", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host), Timeout: time.Second * 3})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			data, err := session.Output(cmd)
			if (err == nil) != want || (want && (!json.Valid(data) || !strings.Contains(string(data), cmd))) {
				t.Fatal(cmd, err, string(data))
			}
		}
		for _, bad := range []string{"shell", "refresh --force", "status\nid", "dns-check example.org", "core-debug --all", "fix:sys.time", "meduza.reconnect"} {
			call(bad, false)
		}
		call(command, active)
		call("status", !active)
		if calls.Load() != 1 {
			t.Fatal("wrong handler count", calls.Load())
		}
		s.Close()
		if _, ok := s.diagnosticRequest("refresh"); ok {
			t.Fatal("revoked session")
		}
	}
}

func TestDirectSealedCommands(t *testing.T) {
	for _, name := range []string{"dns-check", "core-debug"} {
		t.Run(name, func(t *testing.T) { checkSealedCommand(t, name) })
	}
}
func checkSealedCommand(t *testing.T, command string) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	handler := func(ctx context.Context, name string) (any, error) { calls.Add(1); return "verified-test", nil }
	for _, active := range []bool{false, true} {
		var access DiagnosticsAccess
		if active {
			access = DiagnosticsAccess{Read: handler, Check: handler}
		}
		s, info := testDiagnosticListener(t, DirectOptions{Mode: "sealed", Operator: base64.StdEncoding.EncodeToString(private.PublicKey().Bytes()), Hours: 1, Access: access})
		addr, _ := s.Endpoints()
		keys := operatorKeysForTest(t, private, info.ServerKey)
		path := commandPrefix + command
		stamp, nonce := time.Now().Unix(), strings.Repeat("3b", 16)
		aad := fmt.Appendf(nil, "POST\n%s\n%d\n%s", path, stamp, nonce)
		mac := hmac.New(sha256.New, keys[:32])
		mac.Write(aad)
		header := fmt.Sprintf("VG1 %d.%s.%x", stamp, nonce, mac.Sum(nil))
		call := func(method, target string, want int) []byte {
			t.Helper()
			r, err := http.NewRequest(method, "http://"+addr+target, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", header)
			client := http.Client{Timeout: time.Second * 3, Transport: &http.Transport{}}
			res, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != want || strings.Contains(string(data), "verified-test") {
				t.Fatal(target, res.StatusCode, err)
			}
			return data
		}
		if !active {
			call("POST", path, 404)
			s.Close()
			continue
		}
		call("GET", path, 404)
		call("POST", path+"?arg=bad", 404)
		call("POST", commandPrefix+"shell", 404)
		call("POST", commandPrefix+"refresh", 401)
		call("GET", Path, 401)
		body := call("POST", path, 200)
		call("POST", path, 401)
		block, err := aes.NewCipher(keys[32:])
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil || len(body) < 12 {
			t.Fatal("bad response")
		}
		data, err := gcm.Open(nil, body[:12], body[12:], aad)
		if err != nil || !strings.Contains(string(data), "verified-test") || calls.Load() != 1 {
			t.Fatal(err, calls.Load())
		}
	}
}

func TestRevokeDiagnosticCommand(t *testing.T) {
	started := make(chan struct{})
	done := make(chan bool, 1)
	handler := func(ctx context.Context, _ string) (any, error) { close(started); <-ctx.Done(); return "discard", nil }
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := DirectOptions{Mode: "sealed", Hours: 1, Access: DiagnosticsAccess{Read: handler, Check: handler}, Operator: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())}
	s, _ := testDiagnosticListener(t, opts)
	go func() { _, ok := s.diagnosticRequest("egress-check"); done <- ok }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("not started")
	}
	s.Close()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("revoked output")
		}
	case <-time.After(time.Second):
		t.Fatal("missing cancellation")
	}
}
