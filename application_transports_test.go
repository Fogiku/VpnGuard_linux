package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestApplicationRealHTTP3AndUDPProbes(t *testing.T) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certs := x509.NewCertPool()
	certs.AddCert(fixture.Certificate())
	certificate := fixture.TLS.Certificates[0]
	fixture.Close()
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/restricted" {
				w.WriteHeader(http.StatusUnavailableForLegalReasons)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = server.Serve(packet) }()
	t.Cleanup(func() { _ = server.Close(); _ = packet.Close() })
	address := packet.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, tc := range []struct{ name, path, sni, want string }{
		{"reachable", "/", "example.com", "responding"},
		{"http-451", "/restricted", "example.com", "http-451"},
		{"tls-mismatch", "/", "invalid.example", "tls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := applicationTarget{ApplicationPolicy{URL: fmt.Sprintf("https://example.com:%d%s", address.Port(), tc.path),
				Transport: "quic"}, "example.com", address}
			at := time.Now()
			got := probeHTTP3(t.Context(), target, dnsEgressBinding{}, &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: certs, ServerName: tc.sni,
			})
			if got != tc.want {
				t.Fatalf("HTTP/3: %q, want %q", got, tc.want)
			}
			t.Logf("HTTP/3 %s %s", got, time.Since(at).Round(time.Millisecond))
		})
	}
	t.Run("quic-drop", func(t *testing.T) {
		silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		addr := silent.LocalAddr().(*net.UDPAddr).AddrPort()
		target := applicationTarget{ApplicationPolicy{URL: fmt.Sprintf("https://example.com:%d/", addr.Port()), Transport: "quic"}, "example.com", addr}
		at := time.Now()
		if got := probeHTTP3(ctx, target, dnsEgressBinding{}, &tls.Config{RootCAs: certs, ServerName: "example.com"}); got != "timeout" {
			t.Fatalf("unanswered QUIC: %s", got)
		}
		t.Logf("HTTP/3 silent UDP timeout %s", time.Since(at).Round(time.Millisecond))
	})
	t.Run("udp-dns", func(t *testing.T) {
		resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer resolver.Close()
		go func() {
			buffer := make([]byte, 4096)
			for i := 0; i < 2; i++ {
				n, peer, err := resolver.ReadFromUDP(buffer)
				if err != nil {
					return
				}
				response := dnsTestResponse(buffer[:n], dnsTestA("control.example", "192.0.2.1", 30))
				if i == 1 {
					response[0] ^= 1
				}
				_, _ = resolver.WriteToUDP(response, peer)
			}
		}()
		target := applicationTarget{ApplicationPolicy{URL: "dns://resolver.example/control.example", Transport: "dns-udp"},
			"resolver.example", resolver.LocalAddr().(*net.UDPAddr).AddrPort()}
		for _, want := range []string{"responding", "unknown"} {
			at := time.Now()
			if got := probeUDPApplication(t.Context(), target, dnsEgressBinding{}); got != want {
				t.Fatalf("DNS over UDP: %q, want %q", got, want)
			}
			t.Logf("DNS/UDP %s %s", want, time.Since(at).Round(time.Millisecond))
		}
	})
}

func TestApplicationSTUNTransactionProof(t *testing.T) {
	request := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	reply := append([]byte{1, 1, 0, 12}, request[4:]...)
	reply = append(reply, 0, 0x20, 0, 8, 0, 1, 0, 0, 192, 0, 2, 8)
	if !validSTUNBindingReply(reply, request) {
		t.Fatal("valid STUN sample rejected")
	}
	reply[19] ^= 0xff
	if validSTUNBindingReply(reply, request) || validSTUNBindingReply(reply[:19], request) {
		t.Fatal("forged or truncated STUN sample accepted")
	}
}

func TestApplicationDynamicAddressesAndDiscovery(t *testing.T) {
	setup(t)
	now := time.Now()
	a, b := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")
	policy := ApplicationPolicy{URL: "https://www.youtube.com/", Transport: "quic"}
	target, err := policy.target()
	if err != nil || target.addr.IsValid() || target.addr.Port() != 443 {
		t.Fatalf("dynamic policy: %#v %v", target, err)
	}
	const client = "10.253.0.2"
	dns := map[applicationDNSKey]applicationDNSProof{
		{client, a}: {"www.youtube.com", now.Add(time.Minute)},
		{client, b}: {"www.youtube.com", now.Add(time.Minute)},
	}
	resources := map[string]routeResource{"direct": {Mark: 20}, "meduza": {Mark: 17}, "awg": {Mark: 18}}
	controller := adaptiveController{global: &GlobalEgressPolicy{Mode: "adaptive", AutoApps: true, Order: []string{"direct", "meduza", "awg"}, IfDown: "block"},
		available:  egressSnapshot{"direct": {up: true}, "meduza": {up: true}, "awg": {up: true}},
		interfaces: map[string]string{"direct": "wan0", "meduza": "out1", "awg": "out2"}, now: now, act: true}
	endpoint := target
	endpoint.addr = netip.AddrPortFrom(a, 443)
	obs := make(map[string]applicationObservation)
	for _, id := range []string{"meduza", "awg"} {
		row := applicationObservation{At: now.Unix(), Active: true, Samples: 100, Successes: 91,
			Revision: applicationRevision(endpoint, "direct", id, dnsEgressBinding{"wan0", 20}, dnsEgressBinding{controller.interfaces[id], resources[id].Mark})}
		if id == "meduza" {
			row.Successes = 60
		}
		for _, name := range []string{"office", "YouTube"} {
			obs[applicationTargetKey(name, "direct", id, endpoint)] = row
		}
	}
	matches := applicationRouteMatches(controller, "office", target, "global", ExitPolicy{}, resources, nil, obs, dns)
	if len(matches) != 2 || matches[0].addr.Addr() != a || matches[0].exit != "awg" || matches[1].addr.Addr() != b || matches[1].exit != "direct" {
		t.Fatalf("only the proven CDN address may use the more reliable reserve: %#v", matches)
	}
	oldSignals := applicationSignals.rows
	applicationSignals.rows = nil
	t.Cleanup(func() { applicationSignals.rows = oldSignals })
	id, reply := uint32(9), false
	packet := flowRow{Source: client, Destination: a.String(), SourcePort: 49152, DestinationPort: 443,
		Protocol: "udp", Mark: 20 << 16, ConntrackID: &id, SeenReply: &reply}
	observeApplicationSignals(nil, []flowRow{packet}, true, now, dns, nil)
	if len(liveApplicationSignals(now)) != 0 {
		t.Fatal("one snapshot is insufficient")
	}
	observeApplicationSignals([]flowRow{packet}, []flowRow{packet}, true, now, dns, nil)
	signals := liveApplicationSignals(now)
	auto := automaticApplicationMatches(controller, controller, resources, obs, dns, signals)
	if len(auto) != 1 || auto[0].client != client || auto[0].protocol != "udp" || auto[0].exit != "awg" {
		t.Fatalf("automatic signal must retain the exact client, address and QUIC port: %#v", auto)
	}
	delete(dns, applicationDNSKey{client, a})
	if got := automaticApplicationMatches(controller, controller, resources, obs, dns, signals); len(got) != 0 {
		t.Fatalf("old address survived DNS rotation: %#v", got)
	}
}

func TestApplicationZapretProofAndRedactedSummary(t *testing.T) {
	setup(t)
	now := time.Now()
	proof := makeZapretPathProof("https://www.youtube.com", "451 0 0.1 0.01 0.02 192.0.2.7", 0, now)
	if proof.Endpoint != "www.youtube.com/?" || proof.Cause != "http-451" {
		t.Fatalf("specialized proof: %#v", proof)
	}
	oldRows := applicationEvidence.Rows
	applicationEvidence.Rows = map[string]applicationObservation{"host.example/secret": {
		At: now.Unix(), Cause: "http-451", Source: "zapret2", Active: true, Samples: 3}}
	t.Cleanup(func() { applicationEvidence.Rows = oldRows })
	summary := summarizeApplications(now)
	raw, _ := json.Marshal(summary)
	if summary.Confirmed != 1 || summary.Sources["zapret2"] != 1 || summary.Causes["http-451"] != 1 ||
		strings.Contains(string(raw), "host.example") || strings.Contains(string(raw), "secret") {
		t.Fatalf("invalid aggregate: %s", raw)
	}
}
