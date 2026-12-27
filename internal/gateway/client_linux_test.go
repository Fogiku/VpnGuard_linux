package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestExpiryBeforeOfflineSampling(t *testing.T) {
	start := time.Unix(1710000000, 0)
	issue := func(valid time.Duration) (string, string) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: start.Add(valid), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		priv, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
	}
	addr := netip.MustParseAddrPort("127.0.0.1:12345")
	for _, controllerFirst := range []bool{false, true} {
		a, b := time.Minute, time.Hour
		if controllerFirst {
			a, b = b, a
		}
		var creds Credentials
		creds.Certificate, creds.Key = issue(a)
		creds.Controller, _ = issue(b)
		id, err := prepare(addr, creds, start)
		if err != nil || !id.until.Equal(start.Add(time.Minute)) {
			t.Fatal("validity intersection", err)
		}
		for _, at := range []time.Time{start.Add(-time.Second), start.Add(time.Minute)} {
			if _, err = prepare(addr, creds, at); err == nil {
				t.Fatal("outside validity accepted")
			}
		}
		if _, err = prepare(netip.MustParseAddrPort("127.0.0.2:12345"), creds, start); err == nil {
			t.Fatal("wrong IP")
		}
	}
}
