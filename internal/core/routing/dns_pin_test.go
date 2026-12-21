package routing

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func domains() (Candidate, Connection) {
	c := profile("home", "vpn1")
	c.Default = Target{Action: Direct}
	r := c.Rules[0]
	r.Domain, r.Class = "Media.Example.", ""
	c.Rules = []Rule{r}
	f := voiceFlow(c.Members[0])
	f.Class = ""
	c.Answers = []Answer{{Member: f.Member, Scope: c.Fence.Scope, Producer: "resolver", Name: "cdn.media.example", Generation: c.Fence.Generation, Address: f.Dst, Observed: 100, Expires: 110}}
	return c, Connection{ID: "first", SrcPort: 3456, Flow: f}
}

func TestDNSBinding(t *testing.T) {
	c, flow := domains()
	up := map[string]bool{"vpn1": true}
	p := compile(t, c)
	check := func(f Flow, when int64, a Action, reason Reason) {
		t.Helper()
		d, err := p.PreviewAt(c.Fence, f, up, when)
		if err != nil || d.Action != a || d.Reason != reason {
			t.Fatal(d, err)
		}
	}
	check(flow.Flow, 99, Block, PendingDNS)
	check(flow.Flow, 100, Route, RuleMatch)
	check(flow.Flow, 109, Route, RuleMatch)
	check(flow.Flow, 110, Block, PendingDNS)
	other := flow.Flow
	other.Member = c.Members[1]
	check(other, 100, Block, PendingDNS)
	other.Member = flow.Flow.Member
	other.Dst = netip.MustParseAddr("192.0.2.13")
	check(other, 100, Block, PendingDNS)
	c.Answers[0].Name = "CDN.MEDIA.EXAMPLE."
	if compile(t, c).Digest() != p.Digest() {
		t.Fatal("normalization")
	}
	alt := c.Answers[0]
	alt.Name = "badmedia.example"
	c.Answers = append(c.Answers, alt)
	p = compile(t, c)
	check(flow.Flow, 100, Block, PendingDNS)
	slices.Reverse(c.Answers)
	if compile(t, c).Digest() != p.Digest() {
		t.Fatal("DNS order changed plan")
	}
	c.Answers = c.Answers[:1]
	p = compile(t, c)
	check(flow.Flow, 100, Direct, DefaultMatch)
	c.Answers[0].Name = "media.example"
	check(flow.Flow, 100, Direct, DefaultMatch)
	if compile(t, c).Digest() == p.Digest() {
		t.Fatal("DNS not bound")
	}
}

func TestDNSValidation(t *testing.T) {
	for _, tc := range []struct {
		change func(*Answer)
		want   error
	}{
		{func(a *Answer) { a.Generation++ }, ErrStale},
		{func(a *Answer) { a.Scope = "work" }, ErrStale},
		{func(a *Answer) { a.Member.Ingress = "wg" }, ErrScope},
		{func(a *Answer) { a.Expires = a.Observed }, ErrInvalid},
		{func(a *Answer) { a.Expires = a.Observed + 86401 }, ErrInvalid},
		{func(a *Answer) { a.Producer = "" }, ErrInvalid},
		{func(a *Answer) { a.Name = "media..example" }, ErrInvalid},
		{func(a *Answer) { a.Name = "*.example" }, ErrInvalid},
		{func(a *Answer) { a.Name = "192.0.2.1" }, ErrInvalid},
		{func(a *Answer) { a.Address = netip.MustParseAddr("::ffff:192.0.2.1") }, ErrInvalid},
	} {
		c, _ := domains()
		tc.change(&c.Answers[0])
		if _, err := Compile(c); !errors.Is(err, tc.want) {
			t.Fatal(c, err)
		}
	}
	c, _ := domains()
	c.Answers = append(c.Answers, c.Answers[0])
	if _, err := Compile(c); err != ErrConflict {
		t.Fatal(err)
	}
	c, _ = domains()
	r := c.Rules[0]
	r.ID, r.Domain = "second", "cdn.media.example"
	c.Rules = append(c.Rules, r)
	if _, err := Compile(c); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
}

func snapshot(t *testing.T, c Candidate) Profiles {
	t.Helper()
	s, err := CompileProfiles([]Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSelectiveReconnect(t *testing.T) {
	c, flow := domains()
	second := flow
	second.ID = "other"
	second.Flow.Member = c.Members[1]
	second.Flow.Protocol = "tcp"
	up := map[string]bool{"vpn1": true, "vpn2": true}
	s := snapshot(t, c)
	first, err := s.Track(c.Fence, flow, Route, "vpn1", up, 100, 120)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Track(c.Fence, flow, Direct, "", up, 100, 120); err != ErrConflict {
		t.Fatal(err)
	}
	other, err := s.Track(c.Fence, second, Direct, "", up, 100, 120)
	if err != nil {
		t.Fatal(err)
	}
	c.Rules[0].Target.Exit = "vpn2"
	if ch, _, _, err := snapshot(t, c).Review(first, c.Fence, flow, up, 101); ch != Stop || err != ErrStale {
		t.Fatal(ch, err)
	}
	c.Fence.Generation++
	c.Fence.Base++
	c.Answers[0].Generation++
	s = snapshot(t, c)
	if ch, d, next, err := s.Review(first, c.Fence, flow, up, 101); ch != Reconnect || d.Exit != "vpn2" || next != (Pin{}) || err != nil {
		t.Fatal(ch, d, err)
	}
	ch, _, refreshed, err := s.Review(other, c.Fence, second, up, 101)
	if ch != Keep || refreshed.expires != 120 || err != nil {
		t.Fatal(ch, err)
	}
	if ch, d, _, err := s.Review(first, c.Fence, flow, up, 110); ch != Stop || d.Reason != PendingDNS || err != nil {
		t.Fatal(ch, d, err)
	}
	if ch, _, _, err := s.Review(refreshed, c.Fence, second, up, 120); ch != Stop || err != ErrStale {
		t.Fatal(ch, err)
	}
	reused := second
	reused.ID = "reused"
	if ch, _, _, err := s.Review(refreshed, c.Fence, reused, up, 102); ch != Stop || err != ErrConflict {
		t.Fatal(ch, err)
	}
	c.Fence.Epoch++
	if ch, _, _, err := s.Review(refreshed, c.Fence, second, up, 102); ch != Stop || err != ErrStale {
		t.Fatal(ch, err)
	}
}

func TestDNSRefreshIPv6(t *testing.T) {
	c, f := domains()
	f.Flow.Src = netip.MustParseAddr("2001:db8::1")
	f.Flow.Dst = netip.MustParseAddr("2001:db8::2")
	c.Rules[0].Src = netip.MustParsePrefix("::/0")
	c.Rules[0].Dst = netip.MustParsePrefix("2001:db8::/32")
	c.Answers[0].Address = f.Flow.Dst
	up := map[string]bool{"vpn1": true}
	pin, err := snapshot(t, c).Track(c.Fence, f, Route, "vpn1", up, 101, 130)
	if err != nil {
		t.Fatal(err)
	}
	c.Answers[0].Expires = 125
	c.Answers[0].Generation++
	c.Fence.Generation++
	next := snapshot(t, c)
	if ch, d, _, err := next.Review(pin, c.Fence, f, up, 111); ch != Keep || d.Exit != "vpn1" || err != nil {
		t.Fatal(ch, d, err)
	}
	if ch, d, _, err := next.Review(pin, c.Fence, f, nil, 111); ch != Stop || d.Reason != NoExit || err != nil {
		t.Fatal(ch, d, err)
	}
}
