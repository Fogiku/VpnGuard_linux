package support

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestWebTailCredentials(t *testing.T) {
	addr := netip.MustParseAddr("100.85.0.1")
	parent := t.TempDir()
	digest := strings.Repeat("12", 32)
	key, _, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(key)
	operator := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	for _, bad := range []string{"private", "no-port", "collision", "digest"} {
		d, p, h, s := digest, operator, 38473, 38474
		switch bad {
		case "private":
			p = "-----BEGIN PRIVATE KEY-----"
		case "no-port":
			s = 0
		case "collision":
			s = h
		case "digest":
			d = "bogus"
		}
		if _, _, e := makeWebFiles(parent, addr, d, p, h, s); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	for _, p := range []string{"", operator} {
		dir, info, e := makeWebFiles(parent, addr, digest, p, 38473, 38474)
		if e != nil {
			t.Fatal(e)
		}
		read := func(name string) []byte { b, _ := os.ReadFile(filepath.Join(dir, name)); return b }
		pair, e := tls.X509KeyPair([]byte(info.Certificate), read("server.key"))
		if e != nil || pair.Leaf.VerifyHostname(addr.String()) != nil || permission(dir) == nil || string(read("token.sha256")) != digest {
			t.Fatal("invalid TLS configuration")
		}
		if p == "" {
			if len(read("ssh.addr")) != 0 || info.HostKey != "" {
				t.Fatal("SSH should be off")
			}
		} else if _, e = configureSSH(read("ssh_host_key"), read("operator.pub")); e != nil || info.HostKey == "" {
			t.Fatal("invalid SSH configuration")
		}
	}
}

// Chromium does not advertise Ed25519 for TLS certificate authentication.
// Go's default TLS client supports it and would miss this regression.
func TestWebCertificateBrowserTLS13(t *testing.T) {
	hello := tls.ClientHelloInfo{
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512},
		SupportedCurves:   []tls.CurveID{tls.X25519, tls.CurveP256},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384},
	}
	for _, ip := range []string{"203.0.113.8", "100.85.0.1"} {
		t.Run(ip, func(t *testing.T) {
			key, crt, err := webCertificate(netip.MustParseAddr(ip), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			pair, err := tls.X509KeyPair(crt, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := hello.SupportsCertificate(&pair); err != nil {
				t.Fatal(err)
			}
			if err := pair.Leaf.VerifyHostname(ip); err != nil {
				t.Fatal(err)
			}
			if pair.Leaf.VerifyHostname("192.0.2.3") == nil {
				t.Fatal("certificate accepted for different IP")
			}
		})
	}
}
