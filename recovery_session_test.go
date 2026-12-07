package main

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRecoveryControlledTCPFailures(t *testing.T) {
	for _, outcome := range []string{"tcp-reset", "tls-timeout"} {
		t.Run(outcome, func(t *testing.T) {
			server, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 750*time.Millisecond)
			defer cancel()
			done := make(chan struct{})
			defer close(done)
			go func() {
				conn, err := server.AcceptTCP()
				if err != nil {
					return
				}
				defer conn.Close()
				if outcome == "tcp-reset" {
					_ = conn.SetLinger(0)
					return
				}
				<-done
			}()
			target := applicationTarget{policy: ApplicationPolicy{URL: "https://fixture.example/"},
				host: "fixture.example", addr: server.Addr().(*net.TCPAddr).AddrPort()}
			if got := probeApplication(ctx, target, dnsEgressBinding{}); got != outcome {
				t.Fatalf("got %q, want %q", got, outcome)
			}
		})
	}
}

func TestRecoveryQualityAndCDNRetirement(t *testing.T) {
	quality := summarizeApplicationSamples([]applicationProbeSample{
		{Outcome: "responding", LatencyMS: 30, BPS: 1_000_000},
		{Outcome: "responding", LatencyMS: 40, BPS: 2_000_000},
		{Outcome: "timeout"},
	}, time.Second)
	if quality.Samples != 3 || quality.Passed != 2 || quality.SpreadMS != 10 ||
		!betterApplicationQuality(quality, &applicationSearchQuality{Passed: 2, MedianMS: 60, SpreadMS: 10}) {
		t.Fatalf("unexpected quality: %#v", quality)
	}

	now := time.Now()
	old := zapretApplicationProfile{Target: RecoveryProbeTarget{Host: "app.example", Address: netip.MustParseAddrPort("192.0.2.5:443")},
		Revision: "before", Expires: now.Add(-time.Second), allowed: func() bool { return true }}
	new := zapretApplicationProfile{Target: RecoveryProbeTarget{Host: "app.example", Address: netip.MustParseAddrPort("192.0.2.6:443")},
		Revision: "after"}
	result, ok := rebaseAfterScopedRetirement([]zapretApplicationProfile{old}, nil, []zapretApplicationProfile{old, new}, now)
	if !ok || len(result) != 1 || result[0].Revision != new.Revision {
		t.Fatalf("removed endpoint unexpectedly retained: %v %v", ok, result)
	}
	if _, ok := rebaseAfterScopedRetirement([]zapretApplicationProfile{old}, []zapretApplicationProfile{new}, nil, now); ok {
		t.Fatal("untested change to active profiles accepted")
	}
}

func TestNTPValidatesOrigin(t *testing.T) {
	policy := ApplicationPolicy{URL: "ntp://time.example", Transport: "ntp"}
	target, err := policy.target()
	if err != nil || target.addr.Port() != 123 || policy.network() != "udp" {
		t.Fatal("NTP URL failed validation", target, err)
	}
	request, reply := make([]byte, 48), make([]byte, 48)
	request[47] = 23
	reply[0], reply[1], reply[31], reply[47] = 0x24, 2, 23, 45
	if !validNTPReply(reply, request) {
		t.Fatal("valid response rejected")
	}
	reply[31]++
	if validNTPReply(reply, request) {
		t.Fatal("unrelated response accepted")
	}
}
