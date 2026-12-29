package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"vpnguard/internal/support"
)

type supportFixture struct {
	dir, https, sshAddr, token string
	client                     *http.Client
	key, host                  ssh.Signer
}

func newSupportFixture(t *testing.T) supportFixture {
	t.Helper()
	address := func() string {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		return l.Addr().String()
	}
	f := supportFixture{dir: t.TempDir(), https: address(), sshAddr: address(), token: strings.Repeat("3f", 32)}
	if e := os.Chmod(f.dir, 0700); e != nil {
		t.Fatal(e)
	}
	write := func(name string, b []byte) {
		if e := os.WriteFile(filepath.Join(f.dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("allow", nil)
	write("https.addr", []byte(f.https))
	write("ssh.addr", []byte(f.sshAddr))
	write("token.sha256", fmt.Appendf(nil, "%x", sha256.Sum256([]byte(f.token))))
	generate := func(name string) (ed25519.PrivateKey, ssh.Signer) {
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		block, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		if name != "" {
			write(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: block}))
		}
		signer, e := ssh.NewSignerFromKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return key, signer
	}
	_, f.key = generate("")
	_, f.host = generate("ssh_host_key")
	write("operator.pub", ssh.MarshalAuthorizedKey(f.key.PublicKey()))
	k, _ := generate("server.key")
	cert := &x509.Certificate{SerialNumber: big.NewInt(5), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	b, e := x509.CreateCertificate(rand.Reader, cert, cert, k.Public(), k)
	if e != nil {
		t.Fatal(e)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
	write("server.crt", crt)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(crt)
	f.client = &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	return f
}
func (f supportFixture) dial(k ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{User: "diagnostics", Timeout: 3 * time.Second, Auth: []ssh.AuthMethod{ssh.PublicKeys(k)}, HostKeyCallback: ssh.FixedHostKey(f.host.PublicKey())})
}
func (f supportFixture) request(t *testing.T, method, path, token string, code int) string {
	t.Helper()
	r, e := http.NewRequest(method, "https://"+f.https+path, nil)
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	resp, e := f.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(resp.Body)
	if e != nil || resp.StatusCode != code || resp.Header.Get("Cache-Control") != "no-store" || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("HTTP %s %d %v", path, resp.StatusCode, e)
	}
	return string(b)
}
func (f supportFixture) closed(t *testing.T) {
	t.Helper()
	for _, addr := range []string{f.https, f.sshAddr} {
		if c, e := net.DialTimeout("tcp", addr, time.Second); e == nil {
			c.Close()
			t.Fatal("listener survived shutdown", addr)
		}
	}
}

func TestSupportSession(t *testing.T) {
	setup(t)
	f := newSupportFixture(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", f.dir)
	t.Setenv("VPNGUARD_OBSERVATION_DIR", f.dir)
	db := filepath.Join(f.dir, "private.db")
	t.Setenv("VPNGUARD_DIAGNOSTIC_DB", db)
	for name, value := range map[string]string{db: "hidden-material", db + "-wal": "123", filepath.Join(f.dir, "latest.json"): fmt.Sprintf(`{"State":"online","Live":{"AtMS":%d,"Revision":42,"Rights":{"QueueLimit":8,"Queued":2},"secret":"hidden-material"}}`, time.Now().UnixMilli())} {
		if e := os.WriteFile(name, []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	f.closed(t)
	if _, e := remMod.Do("support", nil); e != nil {
		t.Fatal(e)
	}
	defer remMod.Do("disable", nil)
	if _, e := remMod.Do("enable", nil); e == nil || remoteOn() {
		t.Fatal("legacy bypass")
	}
	Log("WARN", "hidden-material")
	controllerEvents.record("routes.changed", "hidden-material")
	f.request(t, "GET", support.Path, "wrong", 401)
	for _, p := range []string{"/", "/bundle", "/cmd?c=diagrun", support.Path + "?token=leak"} {
		f.request(t, "GET", p, f.token, 404)
	}
	f.request(t, "POST", support.Path, f.token, 404)
	b := f.request(t, "GET", support.Path, f.token, 200)
	for _, x := range []string{"hidden-material", f.token, db, "Телефон", "PrivateKey"} {
		if strings.Contains(b, x) {
			t.Fatal("unexpected private data")
		}
	}
	for _, x := range []string{`"Revision":42`, `"wal":3`, `"dpi":`, `"linkQuality":`, `"resources":`, `"type":"routes.changed"`} {
		if !strings.Contains(b, x) {
			t.Fatal("missing", x)
		}
	}
	if bad, e := f.dial(f.host); e == nil {
		bad.Close()
		t.Fatal("untrusted SSH key accepted")
	}
	c, e := f.dial(f.key)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if conn, e := c.Dial("tcp", f.https); e == nil {
		conn.Close()
		t.Fatal("SSH forwarding allowed")
	}
	session, e := c.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	if e = session.Start("report; id"); e == nil {
		t.Fatal("unexpected SSH command")
	}
	session.Close()
	c.Close()
	time.Sleep(time.Second)
	c, e = f.dial(f.key)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	session, e = c.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	out, e := session.Output("report")
	if e != nil || !json.Valid(out) || !strings.Contains(string(out), `"Revision":42`) {
		t.Fatalf("ssh report %v", e)
	}
	// The SSH transport must stay alive long enough to finish cleanly, but
	// another channel on it must never deliver a second report.
	_, err := c.NewSession()
	var denied *ssh.OpenChannelError
	if !errors.As(err, &denied) || denied.Reason != ssh.Prohibited {
		t.Fatalf("expected a channel rejection over a live transport, got %v", err)
	}
	c.Close()
	pending, e := f.dial(f.key)
	if e != nil {
		t.Fatal(e)
	}
	defer pending.Close()
	raw, e := net.Dial("tcp", f.https)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	if _, e = remMod.Do("disable", nil); e != nil {
		t.Fatal(e)
	}
	f.closed(t)
	raw.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := raw.Read(make([]byte, 1)); e == nil || os.IsTimeout(e) {
		t.Fatal("active HTTPS socket not closed")
	}
	if _, e := pending.NewSession(); e == nil {
		t.Fatal("active SSH connection not closed")
	}
	if supportRunning() || remoteOn() {
		t.Fatal("still running")
	}
}

func TestSupportFailsClosed(t *testing.T) {
	setup(t)
	f := newSupportFixture(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", "off")
	t.Setenv("VPNGUARD_WEB_SSH", "1")
	saved := gatewayConfig.snapshot()
	t.Cleanup(func() { gatewayConfig.publish(saved) })

	if e := setConfigValues(map[string]string{"remote.enabled": "true", "remote.token": f.token, "remote.until": time.Now().Add(time.Hour).Format(time.RFC3339)}); e != nil {
		t.Fatal(e)
	}
	if code, _ := remoteGet("/bundle", f.token, "127.0.0.1"); code != 403 {
		t.Fatal("old diagnostic token remained valid")
	}
	if _, e := remMod.Do("support", nil); e == nil || len(remMod.Actions()) != 0 || remoteOn() {
		t.Fatal("operator lock bypassed")
	}
	if _, e := remMod.Do("enable", nil); e == nil {
		t.Fatal("legacy lock bypassed")
	}
	t.Setenv("VPNGUARD_OBSERVATION_DIR", f.dir)
	for _, b := range []string{`{"State":"offline","Live":{}}`, `{"State":"online","Live":{"AtMS":123,"Rights":{"QueueLimit":12}}}`, `{}`} {
		if e := os.WriteFile(filepath.Join(f.dir, "latest.json"), []byte(b), 0600); e != nil {
			t.Fatal(e)
		}
		if observeCore(time.Now()) != nil {
			t.Fatal("stale observation")
		}
	}
	start := func(ttl time.Duration) (*support.Session, error) {
		return support.Start(f.dir, ttl, func(context.Context) ([]byte, error) { return []byte("{}"), nil }, func(string) {})
	}
	occupied, e := net.Listen("tcp", f.sshAddr)
	if e != nil {
		t.Fatal(e)
	}
	if s, e := start(time.Minute); e == nil {
		s.Close()
		t.Fatal("partial startup")
	}
	occupied.Close()
	f.closed(t)
	for _, ttl := range []time.Duration{100 * time.Millisecond, time.Minute} {
		s, e := start(ttl)
		if e != nil {
			t.Fatal(e)
		}
		if ttl == time.Minute {
			if e := os.Remove(filepath.Join(f.dir, "allow")); e != nil {
				t.Fatal(e)
			}
		}
		select {
		case <-s.Done():
		case <-time.After(3 * time.Second):
			s.Close()
			t.Fatal("did not revoke")
		}
		f.closed(t)
	}
	if s, e := start(time.Minute); e == nil {
		s.Close()
		t.Fatal("missing local permit")
	}
}
