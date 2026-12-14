package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestApplicationHysteresisAndBoundedEvidence(t *testing.T) {
	one := applicationObservation{At: 100, Revision: "same", Cause: "connect", Control: "responding"}
	state := recordApplicationProbe(applicationObservation{}, one)
	if state.Active || state.Failures != 1 {
		t.Fatalf("one failure must not switch: %#v", state)
	}
	two := one
	two.At += 15
	state = recordApplicationProbe(state, two)
	if !state.Active || state.ChangedAt != two.At {
		t.Fatalf("two paired failures must switch: %#v", state)
	}
	for _, at := range []int64{130, 145, 180} {
		two.At, two.Cause = at, "responding"
		state = recordApplicationProbe(state, two)
		if state.Active != (at == 130 || at == 145) {
			t.Fatalf("unexpected holding at %d: %#v", at, state)
		}
	}
	two.At, two.Revision, two.Cause = 195, "new-binding", "connect"
	if changed := recordApplicationProbe(state, two); changed.Active || changed.Failures != 1 {
		t.Fatalf("new endpoint or binding must not inherit evidence: %#v", changed)
	}
	two.At, two.Control = 210, "connect"
	if changed := recordApplicationProbe(state, two); changed.Active || changed.Failures != 0 {
		t.Fatalf("control failure must withdraw selection: %#v", changed)
	}
}

func TestApplicationDNSAndDPIRequireSameClient(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	target, err := (ApplicationPolicy{URL: "https://app.example/", IPv4: "192.0.2.5", DPI: "tls.example"}).target()
	if err != nil {
		t.Fatal(err)
	}
	cache := newDNSEngine(nil)
	cache.peers = map[dnsPeerKey]*dnsPeerStats{
		{"WG", "10.0.0.1"}: {answers: []dnsSentAnswer{{name: "app.example", addresses: map[string]time.Time{"192.0.2.5": now.Add(30 * time.Second)}}}},
		{"WG", "10.0.0.2"}: {answers: []dnsSentAnswer{{name: "other.example", addresses: map[string]time.Time{"192.0.2.5": now.Add(time.Minute)}}}},
	}
	oldHints := dpiRoutes.hints
	t.Cleanup(func() { dpiRoutes.hints = oldHints })
	key := dpiRouteKey{"10.0.0.1", "192.0.2.5", "tcp", 443}
	dpiRoutes.hints = map[dpiRouteKey]dpiRouteHint{key: {"tls.example", "peer", now.Add(15 * time.Second), false}}
	owners := map[string]string{"10.0.0.1": "peer", "10.0.0.2": "other"}
	proofs := cache.applicationDNS(now)
	if proofs[applicationDNSKey{"10.0.0.1", target.addr.Addr()}].host != "app.example" ||
		proofs[applicationDNSKey{"10.0.0.2", target.addr.Addr()}].host != "other.example" ||
		!applicationDPIExpiry(target, "10.0.0.1", owners, now).Equal(now.Add(15*time.Second)) {
		t.Fatalf("expected separate DNS proofs and a peer-bound nDPI observation: %#v", proofs)
	}
	owners["10.0.0.1"] = "reassigned"
	if valid := applicationDPIExpiry(target, "10.0.0.1", owners, now); !valid.IsZero() {
		t.Fatal("new peer must not inherit DPI evidence")
	}
}

func TestApplicationRoutesRequireExactEndpointAndFailClosedGeo(t *testing.T) {
	setup(t)
	gatewayConfig.values["net.pinFlows"] = "true"
	model := defaultRoutes()
	model.Applications = map[string]ApplicationPolicy{"office": {URL: "https://app.example:8443/", IPv4: "192.0.2.50", Country: "DE"}}
	model.Profiles[0].Rules = []Rule{{ID: "one", Exit: "meduza", Match: "app:office"}, {ID: "all", Exit: "direct", Last: true}}
	if err := validateRoutes(&model); err != nil {
		t.Fatal(err)
	}
	reg := routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}
	script := compileRouteModel(reg, model, []WgClient{{IP: "10.253.0.2"}}).nft
	for _, expected := range []string{
		"ip daddr 192.0.2.50 tcp dport 8443 counter meta mark set 0x1f",
		"ip daddr 192.0.2.50 tcp dport 8443 jump app_geo_DE",
		"chain app_geo_DE", "counter drop comment \"app geo unverified\"",
	} {
		if !strings.Contains(script, expected) {
			t.Fatalf("missing %q in\n%s", expected, script)
		}
	}
	model.Applications["other"] = ApplicationPolicy{URL: "https://other.example:8443/", IPv4: "192.0.2.50"}
	if err := validateRoutes(&model); err == nil {
		t.Fatal("duplicate endpoint has ambiguous geo classification")
	}
	for _, ip := range []string{"127.0.0.1", "192.168.10.1", "169.254.169.254", "100.100.100.200", "::1"} {
		if _, err := (ApplicationPolicy{URL: "https://app.example/", IPv4: ip}).target(); err == nil {
			t.Fatalf("accepted nonpublic %s", netip.MustParseAddr(ip))
		}
	}
}

func TestAdditionalTransportInstancesShareInterfaceRegistry(t *testing.T) {
	setup(t)
	instances, err := configuredTunnelExits("wg-extra", "", "tun-extra",
		transportList{"vpn.extraAmneziaWG", "awg-extra", "awg"}, transportList{"vpn.externalXFRM", "ipsec1", "xfrm"})
	if err != nil || len(instances) != 4 {
		t.Fatalf("registration: %#v %v", instances, err)
	}
	if instances[2].ID() != "awg-out-awg-extra" || instances[3].ID() != "xfrm-out-ipsec1" || !instances[3].Exit().AutoRoutes {
		t.Fatalf("unexpected registered transport IDs: %s %s", instances[2].ID(), instances[3].ID())
	}
	if _, err := configuredTunnelExits("wg-extra", "", "", transportList{"vpn.externalXFRM", "wg-extra", "xfrm"}); err == nil {
		t.Fatal("an interface must not be assigned to two adapters")
	}
}

func BenchmarkAdaptiveRankingWide(b *testing.B) {
	for _, size := range []int{4, 17} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			now := time.Now()
			available, interfaces := make(egressSnapshot), map[string]string{}
			var samples []qualityResult
			var ids []string
			rtt, loss := 10.0, 0.0
			for i := 0; i < size; i++ {
				id := fmt.Sprintf("exit%d", i)
				ids = append(ids, id)
				available[id], interfaces[id] = egressStatus{up: true}, id
				samples = append(samples, qualityResult{ID: id, Iface: id, Target: "1.1.1.1", At: now.Unix(), Loss: &loss, RTT: &rtt, Received: 5})
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = rankedEgress(ids[0], ExitPolicy{Reserves: ids[1:]}, available, interfaces, samples, "1.1.1.1", now)
			}
		})
	}
}
