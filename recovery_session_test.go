package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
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
		applicationQualityUtility(quality) <= applicationQualityUtility(&applicationSearchQuality{Passed: 2, MedianMS: 180, SpreadMS: 80}) {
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

func TestHotScopedListsAndDeploymentHistory(t *testing.T) {
	profiles := testScopedProfiles()
	base := builtinZapretStrategies()[0].Args
	oldLists, nextLists := make(map[string]string), make(map[string]string)
	dir := t.TempDir()
	before, err := composeZapretProfiles(base, profiles, dir, oldLists)
	if err != nil {
		t.Fatal(err)
	}
	profiles[0].Target.Address = netip.MustParseAddrPort("192.0.2.6:443")
	after, err := composeZapretProfiles(base, profiles, dir, nextLists)
	if err != nil || before != after || strings.Contains(after, "--ipset-ip") {
		t.Fatalf("address change altered live arguments: %v %q %q", err, before, after)
	}
	if err := updateZapretLists(nil, oldLists); err != nil {
		t.Fatal(err)
	}
	if err := updateZapretLists(oldLists, nextLists); err != nil {
		t.Fatal(err)
	}
	for path, content := range nextLists {
		data, err := os.ReadFile(path)
		if string(data) != content || err != nil {
			t.Fatalf("loaded %q want %q: %v", data, content, err)
		}
		mode, err := os.Stat(path)
		if err != nil || mode.Mode().Perm() != 0o644 {
			t.Fatalf("the queue worker must be able to read %s: %v %v", path, mode, err)
		}
	}
	for ip := 7; ip <= 22; ip++ {
		profile := profiles[0]
		profile.Target.Address = netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:443", ip))
		profiles = append(profiles, profile)
	}
	if _, err := composeZapretApplicationProfiles(base, profiles); err != nil {
		t.Fatalf("expanded CDN group was rejected: %v", err)
	}

	result := RecoveryApplicationSearchResult{Outcome: "qualified", Family: "only", Deployment: &applicationDeployment{State: "rejected"}}
	record := recordApplicationSearch(applicationSearchRecord{}, applicationSearchJob{}, result, 1000)
	if record.Trials["only"].Passed != 1 || record.Deployment.State != "rejected" || applicationSearchRetry("zapret", record) > 30*time.Second {
		t.Fatalf("deployment failure changed qualification: %+v", record)
	}
}

func TestRecoveryDiagnosticsEvidenceAcrossEndpoints(t *testing.T) {
	proof := &RecoveryProof{Source: "https", Strategy: "generation", ExpiresAt: 190}
	row := applicationObservation{At: 120, Primary: "direct", Host: "app.example", Endpoint: "192.0.2.5:443",
		Transport: "https", PrimaryProof: proof, Cause: "tcp-reset", Control: "responding"}
	other := row
	other.Endpoint, other.Cause = "192.0.2.6:443", "responding"
	evidence := map[string]applicationObservation{"control": other}
	if d := diagnoseRecoveryApplication(row, evidence); d != "address-selective" || recoveryDiagnosisBasis(d) != "matched-controls" {
		t.Fatal(d)
	}
	other.PrimaryPath = "different-path"
	evidence["control"] = other
	if d := diagnoseRecoveryApplication(row, evidence); d != "tcp-reset-on-path" || recoveryDiagnosisBasis(d) != "path-difference" {
		t.Fatal(d)
	}
}
