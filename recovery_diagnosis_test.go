package main

import (
	"strings"
	"testing"
)

func TestRecoveryDiagnosisComparesSameEndpoint(t *testing.T) {
	proof := &RecoveryProof{Source: "https", Strategy: "generation", ExpiresAt: 190}
	row := applicationObservation{At: 120, Primary: "direct", Host: "app.example", Endpoint: "192.0.2.5:443",
		Transport: "https", PrimaryProof: proof, Cause: "tls", Control: "responding"}
	other := row
	other.Host, other.Cause = "control.example", "responding"
	evidence := map[string]applicationObservation{"control": other}
	if got := diagnoseRecoveryApplication(row, evidence); got != "tls-name-selective" {
		t.Fatalf("same IP and port with active alternate name: %s", got)
	}
	other.Endpoint = "192.0.2.6:443"
	evidence["control"] = other
	if got := diagnoseRecoveryApplication(row, evidence); got != "tls-path-selective" {
		t.Fatalf("different address is not an SNI control: %s", got)
	}
	row.Cause, other.Cause, other.Endpoint = "connect-timeout", "connect", "192.0.2.5:8443"
	evidence["control"] = other
	if got := diagnoseRecoveryApplication(row, evidence); got != "ip-path-suspected" {
		t.Fatalf("TCP failures at two responsive control endpoints: %s", got)
	}
	other.PrimaryProof = &RecoveryProof{Source: "https", Strategy: "older generation", ExpiresAt: 190}
	evidence["control"] = other
	if got := diagnoseRecoveryApplication(row, evidence); got != "tcp-path-selective" {
		t.Fatalf("old generation cannot support an IP conclusion: %s", got)
	}
	row.Transport, row.Cause = "quic", "timeout"
	if got := diagnoseRecoveryApplication(row, nil); got != "quic-path-selective" {
		t.Fatalf("UDP timeout attributed to TCP: %s", got)
	}
}

func TestRecoveryEnduranceResetsOnFailedReserve(t *testing.T) {
	row := applicationObservation{At: 100, Cause: "tls", Control: "responding", Revision: "A"}
	one := recordApplicationProbe(applicationObservation{}, row)
	row.At = 115
	two := recordApplicationProbe(one, row)
	row.At = 130
	three := recordApplicationProbe(two, row)
	if !three.Active || three.StableSince != 100 || three.StableProbes != 3 {
		t.Fatal(three)
	}
	row.At, row.Control = 145, "timeout"
	failed := recordApplicationProbe(three, row)
	if failed.Active || failed.StableSince != 0 || failed.StableProbes != 0 {
		t.Fatal(failed)
	}
}

func TestRecoveryQueuedRulesScopeAndWindow(t *testing.T) {
	app, err := (ApplicationPolicy{URL: "https://app.example/", IPv4: "192.0.2.5", Transport: "quic"}).target()
	if err != nil {
		t.Fatal(err)
	}
	rules := zapretAppProbeRules(app, "wan-test")
	for _, expected := range []string{"192.0.2.5 timeout 30s", `oifname "wan-test" ip daddr @targets udp dport 443`, "ct direction original ct original packets 1-9", "meta mark 0x1e", "queue num 200"} {
		if !strings.Contains(rules, expected) {
			t.Fatalf("missing %q in %s", expected, rules)
		}
	}
	if strings.Contains(rules, "bypass") || queuedProbePackets("counter packets 9 bytes 100") != 9 {
		t.Fatal("proof must require actual queue delivery and account for packets")
	}
}
