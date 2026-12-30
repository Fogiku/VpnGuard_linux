package support

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// The browser supplies a token digest and optionally a public SSH key.
// Neither operator secret is accepted or stored on the gateway.
type PublicInfo struct {
	ExpiresAt   time.Time `json:"expiresAt"`
	Certificate string    `json:"certificate"`
	HostKey     string    `json:"hostKey,omitempty"`
	HTTPS       string    `json:"https"`
	SSH         string    `json:"ssh,omitempty"`
}

func WebFiles(digest, operator string, httpsPort, sshPort int) (string, PublicInfo, error) {
	link, err := currentLink()
	if err != nil {
		return "", PublicInfo{}, err
	}
	return makeWebFiles("/run", link.addr, digest, operator, httpsPort, sshPort)
}

func makeWebFiles(parent string, addr netip.Addr, digest, operator string, httpsPort, sshPort int) (string, PublicInfo, error) {
	var info PublicInfo
	valid := func(p int) bool { return p >= 1024 && p <= 65535 }
	if !tailRange.Contains(addr) || !valid(httpsPort) || operator != "" && (!valid(sshPort) || sshPort == httpsPort) {
		return "", info, errors.New("укажите разные порты от 1024 до 65535")
	}
	if b, err := hex.DecodeString(digest); err != nil || len(b) != 32 {
		return "", info, errors.New("нужен SHA-256 токена оператора")
	}
	files := map[string][]byte{"allow": nil, "https.addr": []byte("tailscale:" + strconv.Itoa(httpsPort)), "token.sha256": []byte(digest)}
	if operator != "" {
		pub, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(operator))
		if len(operator) > 1024 || strings.ContainsAny(operator, "\r\n") || err != nil || pub.Type() != ssh.KeyAlgoED25519 || len(opts) > 0 || len(rest) > 0 {
			return "", info, errors.New("для SSH нужен один открытый ключ ssh-ed25519")
		}
		_, secret, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", info, err
		}
		host, err := ssh.NewSignerFromKey(secret)
		if err != nil {
			return "", info, err
		}
		block, err := ssh.MarshalPrivateKey(secret, "vpnguard")
		if err != nil {
			return "", info, err
		}
		files["operator.pub"] = ssh.MarshalAuthorizedKey(pub)
		files["ssh_host_key"] = pem.EncodeToMemory(block)
		files["ssh.addr"] = []byte("tailscale:" + strconv.Itoa(sshPort))
		info.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey())))
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", info, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(65 * time.Minute), IPAddresses: []net.IP{addr.AsSlice()}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, private)
	if err != nil {
		return "", info, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", info, err
	}
	files["server.key"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	files["server.crt"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	info.Certificate = string(files["server.crt"])
	dir, err := os.MkdirTemp(parent, "vpnguard-support-")
	if err != nil {
		return "", info, ErrConfig
	}
	for name, data := range files {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			os.RemoveAll(dir)
			return "", info, ErrConfig
		}
	}
	return dir, info, nil
}
