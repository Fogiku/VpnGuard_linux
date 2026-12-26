package routebridge

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"vpnguard/internal/core/routing"
	"vpnguard/internal/netapi"
)

var owner = routing.Fence{Scope: "home", Base: 1, Generation: 2, Epoch: 1}
var lan = Binding{Member: routing.Member{Client: "one", Ingress: "lan"}, Source: netip.MustParseAddr("10.1.0.2")}

func fixture(t *testing.T, now int64, seq uint64) Input {
	t.Helper()
	r := routing.Rule{ID: "class", Source: "manual", Priority: 1, Class: "media", Direction: "out", Protocol: "udp", Src: netip.MustParsePrefix("10.0.0.0/8"), Dst: netip.MustParsePrefix("198.51.100.0/24"), Target: routing.Target{Action: routing.Route, Exit: "a", Reserve: "b"}}
	p, err := routing.CompileProfiles([]routing.Candidate{{Fence: owner, Members: []routing.Member{lan.Member}, Rules: []routing.Rule{r}, Default: routing.Target{Action: routing.Direct}}})
	if err != nil {
		t.Fatal(err)
	}
	c := routing.Connection{ID: "conn", SrcPort: 41000, Flow: routing.Flow{Member: lan.Member, Class: "media", Direction: "out", Protocol: "udp", Src: lan.Source, Dst: netip.MustParseAddr("198.51.100.8"), DstPort: 443}}
	s := routing.Sample{Serial: 5, Observation: routing.ConnectionObservation{Connection: c, Actual: routing.Route, Exit: "a", Seen: now, Until: now + 50}}
	a := routing.ActivePolicy{Fence: owner, From: now, Until: now + 60, Up: map[string]bool{"a": true, "b": true}}
	return Input{Frame: routing.Frame{Sequence: seq, Policies: p, Active: a, Samples: []routing.Sample{s}}, Classes: []Evidence{{Producer: "dpi", Fence: owner, Serial: s.Serial, Connection: c, Seen: now, Until: now + 25}}}
}

func feed(t *testing.T, records ...Input) ([]Update, error) {
	t.Helper()
	ch := make(chan Input, len(records))
	for _, v := range records {
		ch <- v
	}
	close(ch)
	var out []Update
	err := Run(t.Context(), owner, "dpi", []Binding{lan}, ch, func(_ context.Context, u Update) error {
		out = append(out, u)
		return nil
	})
	if len(out) == 0 || !out[len(out)-1].Review.Reset || !out[len(out)-1].DenyAll {
		t.Fatal("missing shutdown guard")
	}
	return out[:len(out)-1], err
}

func TestClassAndReserve(t *testing.T) {
	now := time.Now().Unix()
	start, next, replay := fixture(t, now, 1), fixture(t, now, 2), fixture(t, now, 3)
	next.Frame.Active.Up["a"] = false
	out, err := feed(t, start, next, replay)
	if err != nil || len(out) != 3 || out[0].DenyAll || out[0].Review.Next != now+25 || !out[1].DenyAll || !out[2].DenyAll {
		t.Fatal(err, len(out))
	}
	if _, err := out[0].Program.Plan(netapi.Apply).Command("op", "session", time.Unix(now+25, 0)); err != nil {
		t.Fatal(err)
	}
	if v := out[1].Review.Changes[0]; v.Change != routing.Reconnect || v.Target.Reason != routing.ReserveUsed || v.Target.Exit != "b" {
		t.Fatal(v)
	}
	if out[2].Review.Changes[0].Cause != routing.ErrStale {
		t.Fatal("replayed retired observation")
	}
	unknown := fixture(t, now, 1)
	unknown.Classes = nil
	out, err = feed(t, unknown)
	if err != nil || len(out) != 1 || !out[0].DenyAll || out[0].Review.Changes[0].Target.Reason != routing.PendingClass {
		t.Fatal("tracker class trusted", err)
	}
}

func TestRevokeOnConflict(t *testing.T) {
	now := time.Now().Unix()
	for name, edit := range map[string]func(*Input){
		"stale":   func(i *Input) { i.Classes[0].Until = now },
		"future":  func(i *Input) { i.Classes[0].Seen += 100 },
		"foreign": func(i *Input) { i.Classes[0].Producer = "client" },
		"policy":  func(i *Input) { i.Classes[0].Fence.Generation++ },
		"owner":   func(i *Input) { i.Classes[0].Fence.Epoch++ },
		"serial":  func(i *Input) { i.Classes[0].Serial++ },
		"tuple":   func(i *Input) { i.Classes[0].Connection.SrcPort++ },
		"source": func(i *Input) {
			i.Frame.Samples[0].Observation.Connection.Flow.Src = netip.MustParseAddr("10.1.0.3")
			i.Classes = nil
		},
		"direction": func(i *Input) { i.Frame.Samples[0].Observation.Connection.Flow.Direction = "in"; i.Classes = nil },
		"same-selector": func(i *Input) {
			s := i.Frame.Samples[0]
			s.Serial++
			s.Observation.Connection.ID = "other"
			i.Frame.Samples = append(i.Frame.Samples, s)
		},
		"direct": func(i *Input) {
			i.Classes[0].Connection.Flow.Class = "other"
			o := &i.Frame.Samples[0].Observation
			o.Connection.ID = "new"
			o.Actual, o.Exit = routing.Direct, ""
			i.Frame.Samples[0].Serial++
			i.Classes[0].Connection.ID = "new"
			i.Classes[0].Serial++
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := fixture(t, now, 2)
			edit(&bad)
			out, err := feed(t, fixture(t, now, 1), bad)
			if err == nil || len(out) != 1 || out[0].DenyAll {
				t.Fatalf("bad frame did not revoke: %v %d", err, len(out))
			}
		})
	}
}

func TestEvidenceExpiryWithoutTracker(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	now := time.Now().Unix()
	first := fixture(t, now, 1)
	first.Classes[0].Until = now + 2
	ch := make(chan Input, 1)
	ch <- first
	var n int
	err := Run(ctx, owner, "dpi", []Binding{lan}, ch, func(_ context.Context, u Update) error {
		n++
		switch n {
		case 1:
			if u.DenyAll || u.Review.Next != now+2 {
				return errors.New("bad lease")
			}
		case 2:
			if u.Review.Reset || !u.DenyAll || u.Review.Changes[0].Change != routing.Stop || time.Now().Unix() < now+2 {
				return errors.New("bad expiry")
			}
			close(ch)
		case 3:
			if !u.Review.Reset || !u.DenyAll {
				return errors.New("bad shutdown")
			}
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Fatal(err, n)
	}
}

func TestSerialBoundDigest(t *testing.T) {
	now := time.Now().Unix()
	get := func(serial uint64) string {
		i := fixture(t, now, 1)
		i.Classes[0].Serial = serial
		i.Frame.Samples[0].Serial = serial
		out, err := feed(t, i)
		if err != nil || len(out) != 1 {
			t.Fatal(err, len(out))
		}
		q, err := out[0].Program.Plan(netapi.Apply).Command("op", "session", time.Unix(now+25, 0))
		if err != nil {
			t.Fatal(err)
		}
		return q.PlanDigest
	}
	if get(1) == get(2) || get(1) != get(1) {
		t.Fatal("selector identity")
	}
}
