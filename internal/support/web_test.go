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
