package routing

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func profile(scope, exit string) Candidate {
	voice := Rule{ID: "voice", Source: "manual", Priority: 10, Class: "discord", Protocol: "udp", Direction: "out",
		Src: netip.MustParsePrefix("0.0.0.0/0"), Dst: netip.MustParsePrefix("192.0.2.0/24"), FirstPort: 50000, LastPort: 50100,
		Target: Target{Action: Route, Exit: exit}}
	video := voice
	video.ID, video.Class, video.Protocol, video.FirstPort, video.LastPort = "video", "youtube", "tcp", 443, 443
	video.Target = Target{Action: Route, Exit: "vpn2"}
	v6 := video
	v6.ID, v6.Src, v6.Dst = "video6", netip.MustParsePrefix("::/0"), netip.MustParsePrefix("2001:db8::/32")
	return Candidate{Fence: Fence{Scope: scope, Base: 3, Epoch: 2, Generation: 7},
		Members: []Member{{"pc1", "lan"}, {"pc2", "wg"}}, Rules: []Rule{voice, video, v6}, Default: Target{Action: Block}}
}
func voiceFlow(m Member) Flow {
	return Flow{Member: m, Class: "discord", Direction: "out", Protocol: "udp",
		Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("192.0.2.12"), DstPort: 50000}
}
func compile(t *testing.T, c Candidate) Plan {
	t.Helper()
	p, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func expect(t *testing.T, p Plan, f Flow, up map[string]bool, want Decision) {
	t.Helper()
	got, err := p.Preview(p.Preconditions(), f, up)
	if err != nil || got != want {
		t.Fatalf("%+v for %+v: got %+v %v, want %+v", p.Preconditions(), f, got, err, want)
	}
}

func TestProfileGolden(t *testing.T) {
	up := map[string]bool{"vpn1": true, "vpn2": true, "zapret": true}
	for _, tc := range []struct{ scope, exit string }{{"one", "vpn1"}, {"two", "zapret"}} {
		c := profile(tc.scope, tc.exit)
		p := compile(t, c)
		for _, m := range c.Members {
			f := voiceFlow(m)
			if m.Ingress == "wg" {
				f.Src = netip.MustParseAddr("10.1.0.2")
			}
			for _, port := range []uint16{50000, 50001, 50100} {
				f.DstPort = port
				expect(t, p, f, up, Decision{"voice", "manual", Route, tc.exit, RuleMatch})
			}
			expect(t, p, f, nil, Decision{"voice", "manual", Block, "", NoExit})
			f.DstPort = 50101
			expect(t, p, f, up, Decision{Action: Block, Reason: DefaultMatch})
			f.Class, f.Protocol, f.DstPort = "youtube", "tcp", 443
			expect(t, p, f, up, Decision{"video", "manual", Route, "vpn2", RuleMatch})
			f.Src, f.Dst = netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("2001:db8:2::1")
			expect(t, p, f, up, Decision{"video6", "manual", Route, "vpn2", RuleMatch})
			f.Direction = "in"
			expect(t, p, f, up, Decision{Action: Block, Reason: DefaultMatch})
		}
	}
}

func TestPriorityAndLoss(t *testing.T) {
	c := profile("home", "vpn1")
	c.Default = Target{Action: Direct}
	c.Rules[0].Target.Reserve = "vpn2"
	override := c.Rules[0]
	override.ID, override.Priority, override.Client, override.Target = "deny", 1, "pc1", Target{Action: Block}
	c.Rules = append(c.Rules, override)
	p := compile(t, c)
	f := voiceFlow(c.Members[0])
	up := map[string]bool{"vpn2": true, "direct": true}
	expect(t, p, f, up, Decision{"deny", "manual", Block, "", RuleMatch})
	f.Member = c.Members[1]
	expect(t, p, f, up, Decision{"voice", "manual", Route, "vpn2", ReserveUsed})
	up["vpn2"] = false
	expect(t, p, f, up, Decision{"voice", "manual", Block, "", NoExit})
	f.Class = ""
	expect(t, p, f, up, Decision{"voice", "manual", Block, "", PendingClass})
	f.Class = "other"
	expect(t, p, f, up, Decision{Action: Direct, Reason: DefaultMatch})
}

func TestImmutablePreview(t *testing.T) {
	c := profile("home", "vpn1")
	p := compile(t, c)
	f := voiceFlow(c.Members[0])
	c.Rules[0].Dst = netip.MustParsePrefix("192.0.2.25/24")
	slices.Reverse(c.Members)
	slices.Reverse(c.Rules)
	q := compile(t, c)
	if q.Digest() != p.Digest() || !slices.Equal(q.Rules(), p.Rules()) || !slices.Equal(q.Exits(), []string{"vpn1", "vpn2"}) {
		t.Fatal("unstable normalization")
	}
	c.Rules[2].Target = Target{Action: Direct}
	if compile(t, c).Digest() == p.Digest() {
		t.Fatal("target not bound")
	}
	c.Members[1].Client = "third"
	p.Exits()[0] = "changed"
	p.Rules()[0].Target = Target{Action: Direct}
	expect(t, p, f, map[string]bool{"vpn1": true}, Decision{"voice", "manual", Route, "vpn1", RuleMatch})
	if p.Exits()[0] != "vpn1" || !slices.Equal(p.Rules(), q.Rules()) {
		t.Fatal("plan mutated")
	}
}

func TestInvalidPreviewFailsClosed(t *testing.T) {
	c := profile("home", "vpn1")
	c.Default = Target{Action: Direct}
	p := compile(t, c)
	f := voiceFlow(c.Members[0])
	for _, mutate := range []func(*Fence){
		func(x *Fence) { x.Scope = "other" }, func(x *Fence) { x.Base++ }, func(x *Fence) { x.Generation++ }, func(x *Fence) { x.Epoch++ },
	} {
		fence := c.Fence
		mutate(&fence)
		if d, err := p.Preview(fence, f, nil); err != ErrStale || d.Action != Block {
			t.Fatal(d, err)
		}
	}
	f.Member.Ingress = "wg"
	if d, err := p.Preview(c.Fence, f, nil); err != ErrScope || d.Action != Block {
		t.Fatal(d, err)
	}
	f.Member = c.Members[0]
	for _, ip := range []string{"::ffff:192.0.2.1", "2001:db8::1", "fe80::1%net"} {
		f.Dst = netip.MustParseAddr(ip)
		if d, err := p.Preview(c.Fence, f, nil); err != ErrInvalid || d.Action != Block {
			t.Fatal(d, err)
		}
	}
}

func TestInvalidAndAmbiguous(t *testing.T) {
	for _, tc := range []struct {
		change func(*Rule)
		want   error
	}{
		{func(r *Rule) { r.ID = "voice"; r.Priority++ }, ErrConflict},
		{func(r *Rule) { r.Dst = netip.MustParsePrefix("192.0.2.128/25"); r.Class = ""; r.FirstPort = 50100 }, ErrConflict},
		{func(r *Rule) { r.Client = "pc1"; r.Ingress = "wg" }, ErrScope},
		{func(r *Rule) { r.Target.Reserve = "direct" }, ErrInvalid},
		{func(r *Rule) { r.Target.Reserve = "vpn1" }, ErrInvalid},
		{func(r *Rule) { r.Src = netip.Prefix{} }, ErrInvalid},
		{func(r *Rule) { r.LastPort = 49999 }, ErrInvalid},
		{func(r *Rule) { r.FirstPort = 0 }, ErrInvalid},
		{func(r *Rule) { r.Dst = netip.MustParsePrefix("::/0") }, ErrInvalid},
		{func(r *Rule) { r.Protocol = "any" }, ErrInvalid},
		{func(r *Rule) { r.FirstPort = 50101; r.LastPort = 50200 }, nil},
		{func(r *Rule) { r.Class = "other" }, nil},
	} {
		c := profile("home", "vpn1")
		x := c.Rules[0]
		x.ID = "second"
		tc.change(&x)
		c.Rules = append(c.Rules, x)
		if _, err := Compile(c); !errors.Is(err, tc.want) {
			t.Fatalf("%+v: %v, want %v", x, err, tc.want)
		}
	}
}

func TestProfileOwnership(t *testing.T) {
	a, b := profile("home", "vpn1"), profile("work", "zapret")
	b.Members = []Member{{"pc3", "lan"}, {"pc4", "wg"}}
	up := map[string]bool{"vpn1": true, "zapret": true}
	set, err := CompileProfiles([]Candidate{a, b})
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []Candidate{a, b} {
		for _, m := range c.Members {
			f := voiceFlow(m)
			want := []string{"vpn1", "zapret"}[i]
			d, err := set.Preview(c.Fence, f, up)
			if err != nil || d.Action != Route || d.Exit != want {
				t.Fatal(m, d, err)
			}
			foreign := []Fence{b.Fence, a.Fence}[i]
			if d, err := set.Preview(foreign, f, up); err != ErrScope || d.Action != Block {
				t.Fatal("crossed profiles", m, d, err)
			}
		}
	}
	if _, err := CompileProfiles([]Candidate{a, a}); err != ErrConflict {
		t.Fatal("duplicate profile", err)
	}
	b.Members[0] = a.Members[0]
	bad, err := CompileProfiles([]Candidate{a, b})
	if err != ErrConflict {
		t.Fatal("accepted competing bindings", err)
	}
	f := voiceFlow(a.Members[0])
	if d, err := bad.Preview(a.Fence, f, up); err != ErrScope || d.Action != Block {
		t.Fatal("partial publication", d, err)
	}
	if d, err := set.Preview(a.Fence, f, up); err != nil || d.Exit != "vpn1" {
		t.Fatal("prior snapshot changed", d, err)
	}
}
