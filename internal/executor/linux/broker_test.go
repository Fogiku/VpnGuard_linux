package linux

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vpnguard/internal/netapi"
)

type fakeTable struct {
	present, foreign, lose bool
	writes                 int
}

func (b *fakeTable) observe(ctx context.Context, _ Program) (bool, error) {
	if b.foreign {
		return false, netapi.ErrConflict
	}
	return b.present, ctx.Err()
}
func (b *fakeTable) change(_ context.Context, _ Program, phase netapi.Phase) error {
	b.writes++
	b.present = phase == netapi.Apply
	if b.lose {
		return errors.New("lost reply")
	}
	return nil
}

func rule() Entry {
	return Entry{Ingress: "vglan", Source: netip.MustParseAddr("10.1.0.2"), Destination: netip.MustParseAddr("198.51.100.10"), Protocol: "udp", Port: 18080, Path: ExitA}
}
func TestBoundSelectors(t *testing.T) {
	compile := func(rules ...Entry) (Program, error) {
		return Compile([32]byte{1}, 1, 2, netapi.Window{From: 1, Until: 2}, rules)
	}
	a, b := rule(), rule()
	b.Path = ExitB
	if _, err := compile(a, b); err != netapi.ErrConflict {
		t.Fatal(err)
	}
	b.Protocol = "tcp"
	p, err := compile(b, a)
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := compile(a, b)
	if err != nil || p != reversed {
		t.Fatal("unstable plan", err)
	}
	b.Path = Block
	different, err := compile(b, a)
	if err != nil || different.apply == p.apply || !strings.Contains(different.script, "tcp dport 18080 drop") {
		t.Fatal("unbound decisions", err)
	}
	for _, change := range []func(*Entry){
		func(e *Entry) { e.Source = netip.MustParseAddr("::1") }, func(e *Entry) { e.Ingress = "lo" }, func(e *Entry) { e.Protocol = "tcp drop" }, func(e *Entry) { e.Port = 0 }, func(e *Entry) { e.Path = 3 },
	} {
		v := a
		change(&v)
		if _, err := compile(v); err != netapi.ErrInvalid {
			t.Fatal(v, err)
		}
	}
}

func lab(t *testing.T) (*Executor, *fakeTable, netapi.Command, netapi.Command) {
	t.Helper()
	now := time.Now().Unix()
	p, err := Compile([32]byte{3}, 1, 2, netapi.Window{From: now, Until: now + 60}, []Entry{rule()})
	if err != nil {
		t.Fatal(err)
	}
	a := netapi.Authority{OperationID: "op", CorrelationID: "session", Enabled: true, Peer: netapi.Owner, Epoch: 1, Generation: 2, Supported: netapi.Linux | netapi.IPv4 | netapi.NAT | netapi.Conntrack}
	b := &fakeTable{}
	cmd := func(plan netapi.Plan) netapi.Command {
		q, err := plan.Command(a.OperationID, a.CorrelationID, time.Unix(now+60, 0))
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	return &Executor{program: p, authority: a, backend: b}, b, cmd(p.apply), cmd(p.undo)
}
func TestIndeterminateAndInverse(t *testing.T) {
	ctx := t.Context()
	e, b, q, u := lab(t)
	if _, err := e.Execute(ctx, u); err != netapi.ErrConflict {
		t.Fatal(err)
	}
	b.lose = true
	r, err := e.Execute(ctx, q)
	if err == nil || r.Status != "unknown" || r.Validate(q) != nil {
		t.Fatal(r, err)
	}
	if _, err := e.Execute(ctx, u); err != netapi.ErrConflict {
		t.Fatal("undo before readback", err)
	}
	b.lose = false
	if r, err = e.Inspect(ctx, q.OperationID, q.Phase); err != nil || r.Status != "executed" {
		t.Fatal(r, err)
	}
	b.foreign = true
	if _, err = e.Execute(ctx, u); err != netapi.ErrConflict || b.writes != 1 {
		t.Fatal("foreign table modified", err)
	}
	b.foreign = false
	for i := 0; i < 2; i++ {
		if r, err = e.Execute(ctx, u); err != nil || r.Status != "executed" || r.Validate(u) != nil {
			t.Fatal(r, err)
		}
	}
	if _, err = e.Execute(ctx, q); err != netapi.ErrConflict || b.writes != 2 || b.present {
		t.Fatal(err)
	}
}
func TestSerializedAndFenced(t *testing.T) {
	e, b, q, u := lab(t)
	changed := q
	changed.OperationID = "other"
	if _, err := e.Execute(t.Context(), changed); err != netapi.ErrDenied || b.writes != 0 {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := 0; i < 12; i++ {
		group.Go(func() {
			r, err := e.Execute(t.Context(), q)
			if err != nil || r.Validate(q) != nil || r.Status != "executed" {
				t.Error(err, r)
			}
		})
	}
	group.Wait()
	e.Revoke()
	if _, err := e.Execute(t.Context(), u); err != netapi.ErrDenied || b.writes != 1 {
		t.Fatal(err, b.writes)
	}
}

func TestPreserveConnectionMarks(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		for _, v6 := range []bool{false, true} {
			e := rule()
			e.Protocol = proto
			if v6 {
				e.Source = netip.MustParseAddr("fd00:1::2")
				e.Destination = netip.MustParseAddr("2001:db8:100::10")
			}
			for _, path := range []Path{Block, ExitA, ExitB} {
				e.Path = path
				script, expected := render([]Entry{e}, netapi.Window{From: 1, Until: 2})
				for _, body := range []string{script, expected} {
					if path == Block {
						if strings.Contains(body, "ct mark") {
							t.Fatal(body)
						}
						continue
					}
					mark := "0x00000065"
					if path == ExitB {
						mark = "0x00000066"
					}
					prefix := proto + " dport 18080 "
					keep := strings.Index(body, prefix+"ct mark "+mark+" meta mark set "+mark+" accept")
					admit := strings.Index(body, prefix+"ct state new ct mark 0x00000000 meta mark set "+mark+" ct mark set meta mark accept")
					drop := strings.Index(body, prefix+"drop")
					if keep < 0 || admit <= keep || drop <= admit || strings.Count(body, "ct mark set") != 1 {
						t.Fatal(body)
					}
				}
			}
		}
	}
}

func TestPacketDeadlines(t *testing.T) {
	w := netapi.Window{From: 1704067200, Until: 1704067260}
	e := rule()
	e.Until = w.From + 15
	build := func() (Program, error) { return Compile([32]byte{1}, 1, 2, w, []Entry{e}) }
	p, err := build()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{p.script, p.expected} {
		expiry := strings.Index(text, `udp dport 18080 meta time >= "2024-01-01 00:00:15" drop`)
		if expiry < 0 || expiry >= strings.Index(text, "ct mark 0x00000065") {
			t.Fatal(text)
		}
		for _, lan := range []string{"vglan", "vgwg"} {
			prefix := `iifname "` + lan + `" `
			start := strings.Index(text, prefix+`meta time < "2024-01-01 00:00:00" drop`)
			end := strings.Index(text, prefix+`meta time >= "2024-01-01 00:01:00" drop`)
			pass := strings.Index(text, prefix+`oifname "vgouta"`)
			if start < 0 || end <= start || pass <= end {
				t.Fatal(text)
			}
		}
	}
	e.Until++
	if q, err := build(); err != nil || p.apply == q.apply {
		t.Fatal("deadline not bound", err)
	}
	for _, e.Until = range []int64{-1, w.From, w.Until + 1} {
		if _, err := build(); err != netapi.ErrInvalid {
			t.Fatal(e.Until, err)
		}
	}
	e.Until = 0
	w.Until = 1<<53 - 1
	if _, err := build(); err != netapi.ErrInvalid {
		t.Fatal("overflow", err)
	}
}

func TestObservedSelectors(t *testing.T) {
	compile := func(rows ...Entry) (Program, error) {
		return Compile([32]byte{1}, 1, 2, netapi.Window{From: 1, Until: 60}, rows)
	}
	a, b := rule(), rule()
	a.Until, b.Until = 30, 40
	b.Path = ExitB
	if _, err := compile(a, b); err != netapi.ErrConflict {
		t.Fatal("different TTLs", err)
	}
	a.SourcePort = 50100
	for _, rows := range [][]Entry{{a, b}, {b, a}} {
		if _, err := compile(rows...); err != netapi.ErrConflict {
			t.Fatal("wildcard overlap", err)
		}
	}
	b.SourcePort = a.SourcePort
	if _, err := compile(a, b); err != netapi.ErrConflict {
		t.Fatal("same socket", err)
	}
	b.SourcePort++
	p, err := compile(b, a)
	if err != nil {
		t.Fatal(err)
	}
	q, err := compile(a, b)
	if err != nil || p.script != q.script {
		t.Fatal("noncanonical", err)
	}
	for _, text := range []string{p.script, p.expected} {
		if strings.Contains(text, "ct state new") || strings.Contains(text, "ct mark set") ||
			!strings.Contains(text, "udp sport 50100 udp dport 18080 ct state established ct mark 0x00000065 meta mark set 0x00000065 accept") ||
			!strings.Contains(text, "udp sport 50101 udp dport 18080 ct state established ct mark 0x00000066 meta mark set 0x00000066 accept") ||
			!strings.Contains(text, `udp sport 50100 udp dport 18080 meta time >= "1970-01-01 00:00:30" drop`) ||
			!strings.Contains(text, "udp sport 50101 udp dport 18080 drop") {
			t.Fatal("unsafe observation projection", text)
		}
	}
}

func TestInspectMissingIsScoped(t *testing.T) {
	e, _, q, u := lab(t)
	if _, err := e.Inspect(t.Context(), q.OperationID, q.Phase); err != netapi.ErrNoAttempt {
		t.Fatal(err)
	}
	if _, err := e.Inspect(t.Context(), "other", q.Phase); err != netapi.ErrConflict {
		t.Fatal(err)
	}
	if _, err := e.Inspect(t.Context(), u.OperationID, "other"); err != netapi.ErrConflict {
		t.Fatal(err)
	}
	if err := e.Revoke(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Inspect(t.Context(), u.OperationID, u.Phase); err != netapi.ErrDenied {
		t.Fatal(err)
	}
}
