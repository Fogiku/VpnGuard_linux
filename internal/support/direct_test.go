package support

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestDirectSessions(t *testing.T) {
	token := strings.Repeat("a", 64)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	bind := netip.MustParseAddr("192.168.11.6")
	const external = "203.0.113.8"
	for _, mode := range []string{"http", "https", "ssh"} {
		t.Run(mode, func(t *testing.T) {
			o := DirectOptions{Mode: mode, Hours: 6, Digest: digest}
			want := "127.0.0.1:38473"
			if mode != "http" {
				o.Bind, o.External = bind.String(), external
				want = o.Bind + ":38473"
			}
			if mode == "ssh" {
				o.Operator = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
				o.Digest = ""
				want = o.Bind + ":38474"
			}
			var lost atomic.Bool
			interfaces := func() map[netip.Addr]int {
				if lost.Load() {
					return nil
				}
				return map[netip.Addr]int{bind: 5}
			}
			listener := func(network, address string) (net.Listener, error) {
				if network != "tcp4" || address != want {
					t.Fatalf("unexpected bind %s", address)
				}
				return net.Listen("tcp4", "127.0.0.1:0")
			}
			report := func(context.Context) ([]byte, error) { return []byte("safe"), nil }
			invalid := []DirectOptions{{Mode: "http", Bind: "0.0.0.0", Digest: digest, Hours: 1}, {Mode: "https", Bind: bind.String(), External: "192.168.0.1", Digest: digest, Hours: 1}, {Mode: "ssh", Bind: bind.String(), External: external, Hours: 1, Operator: "bad"}, {Mode: "http", Digest: digest, Hours: 2}, {Mode: "http", Hours: 1}, {Mode: "other", Hours: 1}}
			for _, bad := range invalid {
				if s, _, e := startDirect(bad, report, func(string) {}, interfaces, listener); e == nil {
					s.Close()
					t.Fatal("invalid options accepted")
				}
			}
			s, info, err := startDirect(o, report, func(string) {}, interfaces, listener)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.DirectMode() != mode || time.Until(info.ExpiresAt) < 5*time.Hour || time.Until(info.ExpiresAt) > 6*time.Hour {
				t.Fatal("mode or expiry")
			}
			addr, sshAddr := s.Endpoints()
			if mode == "ssh" {
				if addr != "" || info.HTTPS != "" || info.Certificate != "" || info.SSH != external+":38474" {
					t.Fatal("unexpected HTTPS listener or credentials")
				}
				host, _, _, _, err := ssh.ParseAuthorizedKey([]byte(info.HostKey))
				if err != nil {
					t.Fatal(err)
				}
				c, err := ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{User: "diagnostics", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host), Timeout: 3 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				session, err := c.NewSession()
				if err != nil {
					t.Fatal(err)
				}
				if b, err := session.Output("report"); err != nil || string(b) != "safe" {
					t.Fatal("SSH report", err)
				}
				addr = sshAddr
			} else {
				if sshAddr != "" || info.SSH != "" || info.HostKey != "" {
					t.Fatal("unexpected SSH")
				}
				tr := &http.Transport{}
				if mode == "https" {
					pool := x509.NewCertPool()
					if !pool.AppendCertsFromPEM([]byte(info.Certificate)) || info.HTTPS != external+":38473" {
						t.Fatal("certificate or URL")
					}
					tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: external, MinVersion: tls.VersionTLS13}
				} else if info.HTTP != want || info.Certificate != "" {
					t.Fatal("HTTP not local")
				}
				client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
				for _, step := range []struct {
					path, token string
					status      int
				}{{Path, "bad", 401}, {"/cmd", token, 404}, {Path, token, 200}, {Path, token, 429}} {
					r, _ := http.NewRequest("GET", mode+"://"+addr+step.path, nil)
					r.Header.Set("Authorization", "Bearer "+step.token)
					resp, err := client.Do(r)
					if err != nil {
						t.Fatal(err)
					}
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if resp.StatusCode != step.status || (step.status == 200 && string(b) != "safe") {
						t.Fatalf("wrong response %d", resp.StatusCode)
					}
				}
			}
			if mode == "https" {
				lost.Store(true)
				select {
				case <-s.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("address disappeared without revocation")
				}
			}
			s.Close()
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				c.Close()
				t.Fatal("socket still open")
			}
		})
	}
}

func TestDirectConnectionBudget(t *testing.T) {
	s := &Session{direct: &directAccess{mode: "http"}}
	ip := netip.MustParseAddr("127.0.0.1")
	now := time.Now()
	if s.admit(netip.MustParseAddr("192.168.1.1"), now) {
		t.Fatal("allowed HTTP outside loopback")
	}
	for i := 0; i < 12; i++ {
		if !s.admit(ip, now) {
			t.Fatal(i)
		}
	}
	if s.admit(ip, now) || !s.admit(ip, now.Add(11*time.Second)) {
		t.Fatal("budget")
	}
}

func TestExternalIPv4Hint(t *testing.T) {
	for _, raw := range []string{"203.0.113.8", "203.0.113.8:51820"} {
		if got := ExternalIPv4Hint(raw); got != "203.0.113.8" {
			t.Fatal(raw, got)
		}
	}
	for _, raw := range []string{"", "router.example:51820", "http://203.0.113.8", "203.0.113.8:65536", "203.0.113.8:0", "203.0.113.8:abc", "192.168.10.1", "100.65.0.1", "::1", "127.0.0.1", "0.0.0.0", "224.0.0.1"} {
		if got := ExternalIPv4Hint(raw); got != "" {
			t.Fatal(raw, got)
		}
	}
}
