package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDPIRouteHintRejectsAmbiguousAndReassignedPeers(t *testing.T) {
	setup(t)
	dpiRoutes.Lock()
	old := dpiRoutes.hints
	dpiRoutes.hints = nil
	dpiRoutes.Unlock()
	t.Cleanup(func() {
		dpiRoutes.Lock()
		defer dpiRoutes.Unlock()
		dpiRoutes.hints = old
	})
	now := time.Now().Truncate(time.Second)
	id, reply := uint32(9), true
	row := flowRow{Protocol: "tcp", Source: "10.253.0.2", Destination: "192.0.2.9", DestinationPort: 443,
		ConntrackID: &id, Zone: 0, SeenReply: &reply, Mark: 0x00140000}
	owners := map[string]string{row.Source: "peer-a"}
	labels := map[dpiRowKey]dpiObservation{
		dpiKey(row): {Flow: flowRow{Application: "TLS.YouTube"}, Last: now, Source: wgMod.iface()},
	}
	if !updateDPIRouteHints([]flowRow{row}, labels, owners, true, now) || len(dpiMatches("tls.youtube", owners, now)) != 1 {
		t.Fatal("verified flow did not yield a route candidate")
	}
	if len(dpiMatches("tls.youtube", map[string]string{row.Source: "peer-b"}, now)) != 0 ||
		len(dpiMatches("tls.youtube", owners, now.Add(dpiRouteTTL))) != 0 {
		t.Fatal("route hint survived an IP ownership change or its TTL")
	}
	labels[dpiKey(row)] = dpiObservation{Flow: flowRow{Application: "TLS.Discord"}, Last: now, Source: wgMod.iface()}
	updateDPIRouteHints([]flowRow{row}, labels, owners, true, now)
	if len(dpiMatches("tls.youtube", owners, now))+len(dpiMatches("tls.discord", owners, now)) != 0 {
		t.Fatal("ambiguous endpoint classified as an application")
	}
	updateDPIRouteHints(nil, nil, owners, false, now)
	if len(dpiRoutes.hints) != 0 {
		t.Fatal("route hint survived loss of event continuity")
	}
	for _, rule := range []Rule{{Match: "dpi:tls,example.test"}, {Match: "dpi:tls", Last: true}, {Match: "dpi:unknown"}} {
		if _, ok, err := dpiRuleLabel(rule); !ok || err == nil {
			t.Fatalf("invalid DPI rule accepted: %+v", rule)
		}
	}
}

func TestManagedStandbyPrewarmCoolAndPromote(t *testing.T) {
	sim := setup(t)
	old := Mods
	t.Cleanup(func() { Mods = old })
	gatewayConfig.values["vpn.extraWireGuard"], gatewayConfig.values[coldWireGuardKey] = "cold1", "cold1"
	cold := &tunnelExit{iface: "cold1"}
	Mods = []Module{cold}
	if err := sim.WriteFile("/etc/wireguard/cold1.conf", "[Interface]\nTable = off\n", 0600); err != nil {
		t.Fatal(err)
	}
	for _, promote := range []bool{false, true} {
		if err := cold.PrepareStandby(time.Now()); err != nil {
			t.Fatal(err)
		}
		cold.Tick()
		if cold.Ready() || !cold.Status().Up || cold.Standby().State != "warm" {
			t.Fatalf("prepared exit became selectable: %+v", cold.Standby())
		}
		if promote {
			if err := cold.Wake(); err != nil {
				t.Fatal(err)
			}
			if !cold.Ready() || cold.Standby().State != "hot" {
				t.Fatal("healthy prepared exit did not become hot")
			}
			if err := cold.CoolStandby(); err != nil || !active("wg-quick@cold1.service") {
				t.Fatal("controller stopped an exit after making it eligible")
			}
		} else {
			if err := cold.CoolStandby(); err != nil {
				t.Fatal(err)
			}
			if cold.Standby().State != "cold" || active("wg-quick@cold1.service") {
				t.Fatal("unused warm exit did not return to cold")
			}
		}
	}
}

func TestEgressCompatibilityAndPressure(t *testing.T) {
	comps := []dependencyStatus{{ID: "wg", State: "detected", Version: "v1.0.0"}, {ID: "custom", State: "unknown"}}
	if got := checkEgressCompatibility(comps, nil, map[string]string{"wg": "v1.0.0"}); got.State != "unknown" {
		t.Fatalf("expected unverified dependency: %+v", got)
	}
	verified := map[string]dependencyIntegrity{"wg": {HashCheck: "mismatch"}}
	if got := checkEgressCompatibility(comps, verified, nil); got.State != "incompatible" ||
		!slices.Contains(got.Issues, "wg:integrity-mismatch") {
		t.Fatalf("dependency hash mismatch was ignored: %+v", got)
	}
	if got := computeResourceBudget(nil, "some avg10=36.00 avg60=2.00", "", ""); got.QualityProbes != 2 || got.DPICapture || got.Prewarm {
		t.Fatalf("CPU pressure did not defer optional work: %+v", got)
	}
	if got := computeResourceBudget(nil, "", "full avg10=12.50 avg60=1.00", ""); got.Profile != "critical" || got.QualityProbes != 1 {
		t.Fatalf("critical memory pressure not recognized: %+v", got)
	}
}

func TestPathDiagnosisReportsEvidence(t *testing.T) {
	for _, tc := range []struct {
		code   int
		stdout string
		want   string
	}{
		{0, "451", "http-451-reported"}, {0, "403", "http-access-denied"}, {6, "000", "dns-resolution"},
		{60, "000", "tls-certificate"}, {28, "000", "timeout-undetermined"}, {0, "000", "undetermined"},
	} {
		if got, _ := diagnoseHTTPSResult(tc.stdout, tc.code); got != tc.want {
			t.Fatalf("code %d output %q: got %s, want %s", tc.code, tc.stdout, got, tc.want)
		}
	}
}

type nftInventoryFixture struct {
	Sys
	text string
	code int
}

func (f nftInventoryFixture) Run(timeout time.Duration, input, name string, args ...string) (string, int) {
	if name == "nft" && strings.Join(args, " ") == "list tables" {
		return f.text, f.code
	}
	return f.Sys.Run(timeout, input, name, args...)
}

func TestEgressRecoveryOnlyUsesSuccessfulTableInventory(t *testing.T) {
	old := S
	t.Cleanup(func() { S = old })
	for _, tc := range []struct {
		text    string
		code    int
		missing bool
	}{
		{"table inet firewall\ntable inet vpnguard\n", 0, false},
		{"table inet firewall\ntable inet vpnguard_boot_123\n", 0, true},
		{"Operation not permitted", 1, false},
	} {
		S = nftInventoryFixture{old, tc.text, tc.code}
		if ownedRouteTableMissing() != tc.missing {
			t.Fatalf("bad absence decision for %q (exit %d)", tc.text, tc.code)
		}
	}
}
