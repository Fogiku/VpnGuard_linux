package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSecureDNSDoHAndDoTVerifyCertificate(t *testing.T) {
	packet, err := dnsRequest("example.test")
	if err != nil {
		t.Fatal(err)
	}
	answer := func(query []byte) []byte {
		reply := append([]byte(nil), query...)
		reply[2] |= 0x80
		return reply
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		q, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "cannot read request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer(q))
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	tlsListener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: server.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsListener.Close()
	go func() {
		for {
			c, err := tlsListener.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err == nil {
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, q); err == nil {
					_, _ = c.Write(append(size[:], answer(q)...))
				}
			}
			_ = c.Close()
		}
	}()
	for _, resolver := range []secureResolver{
		{Transport: "doh", Address: server.Listener.Addr().String(), ServerName: "127.0.0.1"},
		{Transport: "dot", Address: tlsListener.Addr().String(), ServerName: "127.0.0.1"},
	} {
		t.Run(resolver.Transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			reply, err := resolver.query(ctx, packet, net.Dialer{Timeout: time.Second}, roots)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dnsQuestion(reply, true); err != nil {
				t.Fatal(err)
			}
			resolver.ServerName = "wrong-cert.example"
			if _, err := resolver.query(ctx, packet, net.Dialer{Timeout: time.Second}, roots); err == nil {
				t.Fatal("accepted a certificate for a different identity")
			}
		})
	}
}

func TestSecureDNSClientPolicyDoesNotChangeSharedRoutingCache(t *testing.T) {
	setup(t)
	gatewayConfig.values["dns.secureResolvers"] = `{"clients":{"10.253.0.5":{"transport":"doh","address":"192.0.2.53:443","serverName":"resolver.example","egress":"direct"}}}`
	engine := newDNSEngine(func([]byte) ([]byte, error) {
		t.Fatal("client query fell back to the shared resolver")
		return nil, nil
	})
	packet, err := dnsRequest("example.test")
	if err != nil {
		t.Fatal(err)
	}
	peer := net.ParseIP("10.253.0.5")
	if reply, err := dnsQuestion(engine.servePeer(packet, nil, peer), true); err != nil || reply.RCode != 0 || len(reply.Answers) == 0 {
		t.Fatal("the isolated resolver did not answer the client")
	}
	if len(engine.entries) != 0 {
		t.Fatal("an isolated resolver populated the shared cache")
	}
	engine.tracked["example.test"] = time.Now().Add(time.Hour)
	if reply, err := dnsQuestion(engine.servePeer(packet, nil, peer), true); err != nil || reply.RCode != 2 {
		t.Fatal("an isolated resolver answered a domain used by the shared routing model")
	}
}
