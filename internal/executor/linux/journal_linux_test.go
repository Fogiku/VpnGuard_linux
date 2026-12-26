package linux

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpnguard/internal/netapi"
)

func TestRoutePrefix(t *testing.T) {
	ops := operations(netapi.IPv4 | netapi.IPv6)
	if len(ops) != 8 {
		t.Fatal(len(ops))
	}
	lists := map[string]string{"4rule": "0: from all lookup local\n32766: from all lookup main\n"}
	for i, o := range ops {
		key := o.Family + o.Kind
		lists[key] += o.Listing + "\n"
		if n, err := routePrefix(ops, lists); err != nil || n != i+1 {
			t.Fatal(n, err)
		}
	}
	for _, bad := range []string{"101: from all fwmark 0x65 lookup 101", "234: from all fwmark 0x65/0xff lookup 101", "101: from all lookup 102"} {
		lists["4rule"] += bad + "\n"
		if _, err := routePrefix(ops, lists); err == nil {
			t.Fatal(bad)
		}
		lists["4rule"] = strings.TrimSuffix(lists["4rule"], bad+"\n")
	}
	lists["4route"] = ops[2].Listing
	if _, err := routePrefix(ops, lists); err == nil {
		t.Fatal("gap")
	}
	lists["4route"] = ops[0].Listing + "\n" + ops[2].Listing + " metric 7"
	if _, err := routePrefix(ops, lists); err == nil {
		t.Fatal("foreign route")
	}
}
func TestJournalFence(t *testing.T) {
	e, b, q, u := lab(t)
	a := e.authority
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	open := func(ns string) (*Executor, error) {
		v := &Executor{backend: b, program: e.program, authority: a}
		return v, v.openJournal(dir, ns)
	}
	if err := e.openJournal(dir, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := open("test"); err == nil {
		t.Fatal("two owners")
	}
	if _, err := e.Recover(t.Context(), q); err == nil {
		t.Fatal("no durable intent")
	}
	b.lose = true
	if _, err := e.Execute(t.Context(), q); err == nil {
		t.Fatal("no interruption")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := open("wrong"); err == nil {
		t.Fatal("changed namespace")
	}
	b.lose = false
	v, err := open("test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.Inspect(t.Context(), q.OperationID, q.Phase); err != nil || b.writes != 1 {
		t.Fatal(err)
	}
	if err = v.Revoke(); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Execute(t.Context(), u); err != netapi.ErrDenied {
		t.Fatal(err)
	}
	v.Close()
	if _, err = open("test"); err != netapi.ErrDenied {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "intent"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = open("test"); err == nil {
		t.Fatal("corrupt intent accepted")
	}
}

type interruptedLab struct{ nft }

func (b interruptedLab) change(ctx context.Context, p Program, phase netapi.Phase) error {
	guard, _ := render(nil, netapi.Window{})
	if phase == netapi.Compensate {
		guard = "delete table inet " + table + "\n" + guard
	}
	if _, err := b.run(ctx, "nft", guard, "-f", "-"); err != nil {
		return err
	}
	ops := operations(p.features)
	verb := "add"
	if phase == netapi.Compensate {
		verb = "del"
	}
	for i := 0; i < 2; i++ {
		pos := i
		if phase == netapi.Compensate {
			pos = len(ops) - 1 - i
		}
		o := ops[pos]
		args := append([]string{"-" + o.Family, o.Kind, verb}, strings.Fields(o.Args)...)
		if _, err := b.run(ctx, "ip", "", args...); err != nil {
			return err
		}
	}
	return context.Canceled
}

func TestLabInterrupted(t *testing.T) {
	if os.Getenv("VG_LAB_LAN") == "" {
		t.Skip("isolated namespace required")
	}
	v, _, q, u := lab(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	open := func() *Executor {
		e, err := OpenLab(v.program, v.authority, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e.Close() })
		return e
	}
	for _, cmd := range []netapi.Command{q, u} {
		e := open()
		e.backend = interruptedLab{e.backend.(nft)}
		if r, err := e.Execute(t.Context(), cmd); !errors.Is(err, context.Canceled) || r.Status != "unknown" {
			t.Fatal(r, err)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		e = open()
		if _, err := e.Execute(t.Context(), cmd); !errors.Is(err, netapi.ErrConflict) {
			t.Fatal("retry must only inspect", err)
		}
		if r, err := e.Recover(t.Context(), cmd); err != nil || r.Status != "executed" {
			t.Fatal(r, err)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
func TestDualFeatures(t *testing.T) {
	e, _, q, _ := lab(t)
	e.authority.Supported &^= netapi.NAT
	if _, err := e.Execute(t.Context(), q); err != netapi.ErrIncompatible {
		t.Fatal(err)
	}
	r := rule()
	r.Source = netip.MustParseAddr("fd00:1::2")
	r.Destination = netip.MustParseAddr("2001:db8:100::10")
	p, err := Compile([32]byte{1}, 1, 2, netapi.Window{From: 1, Until: 3}, []Entry{r})
	if err != nil || p.features != netapi.Linux|netapi.IPv6|netapi.Conntrack || strings.Contains(p.script, "masquerade") {
		t.Fatal(p, err)
	}
}

func TestNumericStateReadback(t *testing.T) {
	for actual, expected := range map[string]string{
		"ct state 0x2 ct mark 0x2": "ct state established ct mark 0x2",
		"ct state 0xa":             "ct state 0xa",
		"ct state 0x8 ct mark 0x8": "ct state new ct mark 0x8",
		"ct state new":             "ct state new",
		"ct state 0xc":             "ct state 0xc",
		"ct state 0x80":            "ct state 0x80",
		"other state 0x8":          "other state 0x8",
	} {
		if got := strings.Join(nftFields(actual), " "); got != expected {
			t.Fatalf("read-back %q: got %q want %q", actual, got, expected)
		}
	}
}
