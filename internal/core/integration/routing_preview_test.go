package integration

import (
	"net/netip"
	"testing"
	"time"

	"vpnguard/internal/core/routing"
	"vpnguard/internal/netapi"
)

func TestDNSPlanBrokerWindow(t *testing.T) {
	m := routing.Member{Client: "pc", Ingress: "lan"}
	fence := routing.Fence{Scope: "home", Base: 1, Generation: 2, Epoch: 3}
	any4 := netip.MustParsePrefix("0.0.0.0/0")
	rule := routing.Rule{ID: "web", Domain: "media.example", Source: "manual", Priority: 1, Direction: "out", Protocol: "tcp", Src: any4, Dst: any4, Target: routing.Target{Action: routing.Direct}}
	a := routing.Answer{Member: m, Scope: fence.Scope, Producer: "resolver", Name: "media.example", Generation: 2, Address: netip.MustParseAddr("192.0.2.1"), Observed: 100, Expires: 110}
	p, err := routing.Compile(routing.Candidate{Fence: fence, Members: []routing.Member{m}, Rules: []routing.Rule{rule}, Default: routing.Target{Action: routing.Block}, Answers: []routing.Answer{a}})
	if err != nil {
		t.Fatal(err)
	}
	if p.NextDNSChange(99) != 100 || p.NextDNSChange(100) != 110 || p.NextDNSChange(110) != 0 {
		t.Fatal("DNS boundaries")
	}
	features := netapi.Linux | netapi.IPv4 | netapi.DNS
	w := netapi.Window{From: 100, Until: min(120, p.NextDNSChange(100))}
	plan, err := netapi.Stage(netapi.Apply, fence.Epoch, fence.Generation, p.Digest(), w, features, []netapi.Resource{{Namespace: "root", Kind: "nft", ID: "profile"}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := plan.Command("apply", "web", time.Unix(110, 0))
	if err != nil {
		t.Fatal(err)
	}
	auth := netapi.Authority{OperationID: "apply", CorrelationID: "web", Peer: netapi.Owner, Enabled: true, Epoch: 3, Generation: 2, Supported: features}
	if plan.Check(q, auth, time.Unix(109, 0)) != nil || plan.Check(q, auth, time.Unix(110, 0)) != netapi.ErrExpired {
		t.Fatal("DNS validity")
	}
	auth.Generation++
	if plan.Check(q, auth, time.Unix(109, 0)) != netapi.ErrDenied {
		t.Fatal("policy replaced")
	}
}
