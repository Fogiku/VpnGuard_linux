package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testScopedProfiles() []zapretApplicationProfile {
	return []zapretApplicationProfile{
		{Target: RecoveryProbeTarget{Host: "tls.example", Transport: "https", Address: netip.MustParseAddrPort("192.0.2.5:443")},
			args: builtinZapretStrategies()[2].Args},
		{Target: RecoveryProbeTarget{Host: "quic.example", Transport: "quic", Address: netip.MustParseAddrPort("192.0.2.5:443")},
			args: transportReserve.Args},
	}
}

func TestScopedZapretProfilesAndFallback(t *testing.T) {
	base := builtinZapretStrategies()[0].Args
	profiles := testScopedProfiles()
	args, err := composeZapretApplicationProfiles(base, profiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--name=vg-app-1 --filter-l3=ipv4 --filter-tcp=443 --ipset-ip=192.0.2.5 --hostlist-domains=^tls.example",
		"--new=vg-app-2 --filter-l3=ipv4 --filter-udp=443 --ipset-ip=192.0.2.5 --hostlist-domains=^quic.example", "--new=vg-base --payload=tls_client_hello",
	} {
		if !strings.Contains(args, want) {
			t.Fatalf("missing option %q in %s", want, args)
		}
	}
	if strings.Count(args, "--qnum=200") != 1 {
		t.Fatal("combination must use a single queue")
	}
	if _, err := composeZapretApplicationProfiles(base, append(profiles, profiles[0])); err == nil {
		t.Fatal("overlapping scope accepted")
	}
	profiles[0].Target.Host = "tls.example,--other"
	if _, err := composeZapretApplicationProfiles(base, profiles); err == nil {
		t.Fatal("invalid selector accepted")
	}
	if got, err := composeZapretApplicationProfiles(base, nil); got != base || err != nil {
		t.Fatal(got, err)
	}
}

func TestCompatibleCDNEndpointsShareProfile(t *testing.T) {
	profiles := testScopedProfiles()
	other := profiles[0]
	other.Target.Address = netip.MustParseAddrPort("192.0.2.6:443")
	profiles = append(profiles, other)
	args, err := composeZapretApplicationProfiles(builtinZapretStrategies()[0].Args, profiles)
	if err != nil || !strings.Contains(args, "--ipset-ip=192.0.2.5,192.0.2.6 --hostlist-domains=^tls.example") ||
		strings.Contains(args, "--new=vg-app-3") {
		t.Fatalf("compatible addresses were not grouped: %v %s", err, args)
	}
	first, _ := scopedZapretTokens(profiles[0].Target, profiles[0].args)
	second, _ := scopedZapretTokens(other.Target, other.args)
	if zapretMechanism(first) != zapretMechanism(second) || draftHash(first) == draftHash(second) {
		t.Fatal("only the mechanism can be shared across addresses")
	}
}

func TestRecoveryCandidatesAndScheduling(t *testing.T) {
	req := RecoveryApplicationSearchRequest{Target: testScopedProfiles()[0].Target, Diagnosis: "tls-name-selective"}
	candidate, ok := selectApplicationCandidate(req, nil, applicationSearchRecord{}, 1000, "")
	if !ok || !strings.Contains(candidate.Args, "hostfakesplit") {
		t.Fatal(candidate)
	}
	tokens, _ := scopedZapretTokens(req.Target, candidate.Args)
	past := applicationSearchRecord{Trials: map[string]applicationStrategyResult{
		draftHash(tokens): {Attempts: 1, Failed: 1, At: 999},
	}}
	if next, ok := selectApplicationCandidate(req, nil, past, 1000, ""); !ok || next.Args == candidate.Args {
		t.Fatal("failed candidate repeated")
	}
	known := builtinZapretStrategies()[2]
	knownTokens, _ := scopedZapretTokens(req.Target, known.Args)
	shared := map[string]applicationStrategyResult{zapretMechanism(knownTokens): {Attempts: 6, Passed: 6, At: 999}}
	if learned, ok := selectApplicationCandidate(req, nil, past, 1000, "", shared); !ok || learned.Args != known.Args {
		t.Fatal("positive results on another address did not affect ranking")
	}
	req.Target = testScopedProfiles()[1].Target
	var tried = applicationSearchRecord{Trials: make(map[string]applicationStrategyResult)}
	for i := 0; i < 3; i++ {
		next, ok := selectApplicationCandidate(req, nil, tried, 1000, "")
		if !ok {
			t.Fatalf("distinct QUIC variant %d missing", i)
		}
		key, _ := scopedZapretTokens(req.Target, next.Args)
		tried.Trials[draftHash(key)] = applicationStrategyResult{Attempts: 1, Failed: 1, At: 1000}
	}
	if _, ok := selectApplicationCandidate(req, nil, tried, 1000, ""); ok {
		t.Fatal("equivalent QUIC trial repeated")
	}
	now := time.Now()
	jobs := []applicationSearchJob{{priority: 0, queuedAt: now.Add(-time.Minute)}, {priority: 5, queuedAt: now}}
	if recoverySearchNext(jobs, now) != 1 {
		t.Fatal("new urgent trial should win")
	}
	jobs[0].queuedAt = now.Add(-2 * time.Minute)
	if recoverySearchNext(jobs, now) != 0 {
		t.Fatal("older trial must eventually run")
	}
	if depth, drops, ok := nfqLoad("200 85 64 2 65535 3 5 78"); !ok || depth != 64 || drops != 8 {
		t.Fatalf("queue parse: %d %d %t", depth, drops, ok)
	}
}

func TestApplicationGameUDPLoopback(t *testing.T) {
	for _, transport := range []string{"udp-echo", "source-a2s"} {
		t.Run(transport, func(t *testing.T) {
			listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			server := make(chan error, 1)
			go func() {
				buffer := make([]byte, 256)
				n, peer, err := listener.ReadFromUDP(buffer)
				if err != nil {
					server <- err
					return
				}
				if transport == "udp-echo" {
					_, err := listener.WriteToUDP(buffer[:n], peer)
					server <- err
					return
				}
				challenge := []byte{0xff, 0xff, 0xff, 0xff, 0x41, 1, 2, 3, 4}
				if _, err := listener.WriteToUDP(challenge, peer); err != nil {
					server <- err
					return
				}
				n, peer, err = listener.ReadFromUDP(buffer)
				if err == nil && (n != len(sourceInfoQuery)+4 || string(buffer[n-4:n]) != string(challenge[5:])) {
					err = fmt.Errorf("invalid challenge reply")
				}
				if err == nil {
					_, err = listener.WriteToUDP([]byte("\xff\xff\xff\xff\x49\x11name\x00map\x00folder\x00game\x00"), peer)
				}
				server <- err
			}()
			target := applicationTarget{policy: ApplicationPolicy{Transport: transport}, addr: listener.LocalAddr().(*net.UDPAddr).AddrPort()}
			if got := probeGameUDP(t.Context(), target, dnsEgressBinding{}); got != "responding" {
				t.Fatal(got)
			}
			if err := <-server; err != nil {
				t.Fatal(err)
			}
		})
	}
}
