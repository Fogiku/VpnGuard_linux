package routebridge

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"vpnguard/contracts/classification"
	"vpnguard/internal/core/routing"
)

func classifiedFixture(t *testing.T, now int64, seq uint64) Classified {
	i := fixture(t, now, seq)
	s := i.Frame.Samples[0]
	conn := s.Observation.Connection
	tuple := classification.Tuple{Protocol: "udp", Source: netip.AddrPortFrom(conn.Flow.Src, conn.SrcPort), Destination: netip.AddrPortFrom(conn.Flow.Dst, conn.Flow.DstPort)}
	b := classification.Batch{Producer: "runner", Ingress: "lan", StartMS: now*1000 - 5000, EndMS: now * 1000, Rows: []classification.Observation{{Tuple: tuple, FirstMS: now*1000 - 3000, LastMS: now*1000 - 2000, ProtocolID: "7.124", Label: "HTTP.YouTube"}}}
	return Classified{Frame: i.Frame, Fence: owner, Sequence: seq, Batch: b, Witnesses: []Witness{{Serial: s.Serial, Connection: conn, StartedMS: now*1000 - 4000, ConfirmedMS: now * 1000}}}
}
func runFrames(t *testing.T, frames ...Classified) ([]Update, error) {
	t.Helper()
	ch := make(chan Classified, len(frames))
	for _, f := range frames {
		ch <- f
	}
	close(ch)
	var out []Update
	err := RunClassified(t.Context(), owner, "runner", "lan", []Binding{lan}, []Mapping{{"7.124", "HTTP.YouTube", "media"}}, ch, func(_ context.Context, u Update) error { out = append(out, u); return nil })
	if len(out) == 0 || !out[len(out)-1].Review.Reset || !out[len(out)-1].DenyAll {
		t.Fatal("no revocation")
	}
	return out[:len(out)-1], err
}
func TestClassifiedPolicyReview(t *testing.T) {
	now := time.Now().Unix()
	first, second, third := classifiedFixture(t, now, 1), classifiedFixture(t, now, 2), classifiedFixture(t, now, 3)
	second.Frame.Active.Up["a"] = false
	out, err := runFrames(t, first, second, third)
	if err != nil || len(out) != 3 || out[0].DenyAll || out[0].Findings["conn"] != Confirmed || out[0].Review.Next != now+28 {
		t.Fatal("first", err)
	}
	change := out[1].Review.Changes[0]
	if !out[1].DenyAll || change.Change != routing.Reconnect || change.Target.Exit != "b" || change.Target.RuleID != "class" {
		t.Fatal(change)
	}
	if !out[2].DenyAll || out[2].Review.Changes[0].Cause != routing.ErrStale {
		t.Fatal("retired connection reused")
	}
}
func TestClassifiedUnknown(t *testing.T) {
	for finding, edit := range map[Finding]func(*Classified){
		Missing:     func(f *Classified) { f.Batch.Rows[0].Tuple.Source = netip.MustParseAddrPort("10.1.0.2:41001") },
		Unknown:     func(f *Classified) { f.Batch.Rows[0].Label = "Unknown"; f.Batch.Rows[0].ProtocolID = "0" },
		Unmapped:    func(f *Classified) { f.Batch.Rows[0].ProtocolID = "7.125" },
		Unconfirmed: func(f *Classified) { f.Witnesses = nil },
	} {
		f := classifiedFixture(t, time.Now().Unix(), 1)
		edit(&f)
		out, err := runFrames(t, f)
		if err != nil || len(out) != 1 || !out[0].DenyAll || out[0].Findings["conn"] != finding || out[0].Review.Changes[0].Target.Reason != routing.PendingClass {
			t.Fatal(finding, err)
		}
	}
}
func TestClassifiedRevocation(t *testing.T) {
	now := time.Now().Unix()
	for name, edit := range map[string]func(*Classified){
		"client":     func(f *Classified) { f.Witnesses[0].Connection.Flow.Member.Client = "unrelated" },
		"tuple":      func(f *Classified) { f.Witnesses[0].Connection.SrcPort++ },
		"serial":     func(f *Classified) { f.Witnesses[0].Serial++ },
		"reused":     func(f *Classified) { f.Witnesses[0].StartedMS = now*1000 - 2500 },
		"class":      func(f *Classified) { f.Witnesses[0].Connection.Flow.Class = "other" },
		"late":       func(f *Classified) { f.Witnesses[0].ConfirmedMS = now*1000 - 2100 },
		"duplicate":  func(f *Classified) { f.Batch.Rows = append(f.Batch.Rows, f.Batch.Rows[0]) },
		"ingress":    func(f *Classified) { f.Batch.Ingress = "wg" },
		"rollback":   func(f *Classified) { f.Batch.EndMS-- },
		"foreign":    func(f *Classified) { f.Batch.Producer = "untrusted" },
		"generation": func(f *Classified) { f.Fence.Generation++ },
		"sequence":   func(f *Classified) { f.Sequence-- },
		"expired": func(f *Classified) {
			f.Batch.StartMS -= 30000
			f.Batch.Rows[0].FirstMS -= 30000
			f.Batch.Rows[0].LastMS -= 30000
			f.Witnesses[0].StartedMS -= 30000
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := classifiedFixture(t, now, 2)
			edit(&bad)
			out, err := runFrames(t, classifiedFixture(t, now, 1), bad)
			if err == nil || len(out) != 1 || out[0].DenyAll || !errors.Is(err, routing.ErrScope) && !errors.Is(err, routing.ErrStale) && !errors.Is(err, routing.ErrConflict) {
				t.Fatal(err)
			}
		})
	}
}

func TestFirstClassifiedObservationOnWrongExit(t *testing.T) {
	f := classifiedFixture(t, time.Now().Unix(), 1)
	f.Frame.Samples[0].Observation.Exit = "b"
	out, err := runFrames(t, f)
	if err != nil || len(out) != 1 || !out[0].DenyAll {
		t.Fatal(err)
	}
	tr := out[0].Review.Changes[0]
	if tr.Change != routing.Reconnect || tr.Target.RuleID != "class" || tr.Target.Exit != "a" || tr.Cause != routing.ErrConflict {
		t.Fatal(tr)
	}
}
