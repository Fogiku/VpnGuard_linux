package support

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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
	SSHUpgrade         bool      `json:"sshUpgrade,omitempty"`
	Login              string    `json:"login,omitempty"`
	DiagnosticCommands []string  `json:"diagnosticCommands,omitempty"`
	LocalTarget        bool      `json:"localTarget,omitempty"`
	ReplyVia           string    `json:"replyVia,omitempty"`
	CheckPort          int       `json:"checkPort,omitempty"`
	CheckURL           string    `json:"checkURL,omitempty"`
	Sealed             string    `json:"sealed,omitempty"`
	ServerKey          string    `json:"serverKey,omitempty"`
	ExpiresAt          time.Time `json:"expiresAt"`
	Certificate        string    `json:"certificate,omitempty"`
	HostKey            string    `json:"hostKey,omitempty"`
	HTTPS              string    `json:"https,omitempty"`
	HTTP               string    `json:"http,omitempty"`
	Network            string    `json:"network,omitempty"`
	SSH                string    `json:"ssh,omitempty"`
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
		pub, block, err := operatorKeys(operator)
		if err != nil {
			return "", info, err
		}
		files["operator.pub"] = ssh.MarshalAuthorizedKey(pub)
		files["ssh_host_key"] = block.private
		files["ssh.addr"] = []byte("tailscale:" + strconv.Itoa(sshPort))
		info.HostKey = block.public
	}
	key, crt, err := webCertificate(addr, time.Hour)
	if err != nil {
		return "", info, err
	}
	files["server.key"], files["server.crt"] = key, crt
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

type hostKey struct {
	private []byte
	public  string
}

func operatorKeys(operator string) (ssh.PublicKey, *hostKey, error) {
	pub, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(operator))
	if len(operator) > 1024 || strings.ContainsAny(operator, "\r\n") || err != nil || pub.Type() != ssh.KeyAlgoED25519 || len(opts) > 0 || len(rest) > 0 {
		return nil, nil, errors.New("для SSH нужен один открытый ключ ssh-ed25519")
	}
	_, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	host, err := ssh.NewSignerFromKey(secret)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(secret, "vpnguard")
	if err != nil {
		return nil, nil, err
	}
	return pub, &hostKey{pem.EncodeToMemory(block), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey())))}, nil
}

func webCertificate(addr netip.Addr, ttl time.Duration) ([]byte, []byte, error) {
	// Keep Ed25519 for SSH. Chromium TLS clients advertise ECDSA P-256.
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(ttl + 5*time.Minute), IPAddresses: []net.IP{addr.AsSlice()}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &private.PublicKey, private)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
