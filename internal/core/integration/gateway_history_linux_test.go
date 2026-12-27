package integration

import (
	"bufio"
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/core/management"
	"vpnguard/internal/core/pilot"
)

func TestRemoteHistoryPages(t *testing.T) {
	a, first, b, second := twoPools(t)
	x, y := member(t, a, first), member(t, b, second)
	stop, done := startFleet(t, x, y)
	defer stop()
	for i := range remote.PageSize + 2 {
		cmd := fleetEdit(t, x, i)
		cmd.Actor = "private-operator"
		cmd.Token = "secret-" + cmd.Token
		if r := <-submit(t, x, cmd); r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	var revoked atomic.Bool
	f := sessionFleet(t, func(scope string) (pilot.Access, bool) {
		return pilot.Access{Actor: "service_test", Scope: a.Scope, Expires: deadline, Revision: 1, Rights: pilot.ViewProfile | pilot.ReadHistory}, scope == a.Scope && !revoked.Load()
	}, x, y)
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(deadline)
	ended := make(chan error, 1)
	go func() { ended <- management.Serve(t.Context(), server, f, a.Scope) }()
	rd := bufio.NewReaderSize(client, remote.MaxFrame)
	h, err := remote.Read[remote.Hello](rd)
	if err != nil || !h.Valid(a.Scope) {
		t.Fatal("hello", err)
	}
	q := remote.Request{Session: h.Session, ID: "history", Scope: h.Scope, DeadlineMS: deadline.UnixMilli()}
	send := func(method string, after uint64) remote.Reply {
		t.Helper()
		q.Method, q.After = method, after
		q.Sequence++
		if err := remote.Write(client, q); err != nil {
			t.Fatal(err)
		}
		line, err := rd.ReadBytes('\n')
		if err != nil || len(line) > remote.MaxFrame {
			t.Fatal("response framing", err)
		}
		for _, secret := range []string{"private-operator", "secret-", "limits", "service_test", b.Scope} {
			if bytes.Contains(line, []byte(secret)) {
				t.Fatal("sensitive metadata on wire")
			}
		}
		r, err := remote.Read[remote.Reply](bufio.NewReader(bytes.NewReader(line)))
		if err != nil || !r.Valid(q) {
			t.Fatal(method, r, err)
		}
		return r
	}
	send("snapshot", 0)
	info := send("capabilities", 0)
	if info.Capabilities.SetPool || !info.Capabilities.History || info.Capabilities.PageSize != remote.PageSize {
		t.Fatal("wrong session rights")
	}
	page := send("history", 0).History
	if page == nil || len(page.Entries) != remote.PageSize || page.Watermark != remote.PageSize+2 {
		t.Fatal("first page")
	}
	page = send("history", page.Entries[len(page.Entries)-1].Number).History
	if page == nil || len(page.Entries) != 2 || page.Entries[1].Number != page.Watermark {
		t.Fatal("second page")
	}
	page = send("history", page.Watermark).History
	if page == nil || len(page.Entries) != 0 {
		t.Fatal("end of stream")
	}
	revoked.Store(true)
	q.Sequence++
	if err = remote.Write(client, q); err != nil {
		t.Fatal(err)
	}
	if _, err = remote.Read[remote.Reply](rd); err == nil {
		t.Fatal("read after revocation")
	}
	if err = <-ended; err != pilot.ErrDenied {
		t.Fatal("unexpected end", err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestScopedInventoryVisibility(t *testing.T) {
	a, p := lab(t)
	o, stop, done := startPilot(t, a, p)
	defer stop()
	g := pilot.Access{Scope: a.Scope, Actor: "reader", Rights: pilot.ViewProfile, Revision: 8, Expires: time.Now().Add(time.Minute)}
	source := func(string) (pilot.Access, bool) { return g, true }
	calls := 0
	observed := pilot.ModuleSummary{Scope: "office", Observed: time.Now(), Installed: 3, Enabled: 2, Subscribers: 1}
	revoke := false
	fleet, err := pilot.NewFleetWithInventory(source, func(scope string) (pilot.ModuleSummary, bool) {
		calls++
		if revoke {
			g.Revision++
		}
		return observed, true
	}, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fleet.Inspect(t.Context(), "office"); err != pilot.ErrDenied || calls != 0 {
		t.Fatal("outside profile", calls, err)
	}
	for _, test := range []struct {
		scope   string
		age     time.Duration
		visible bool
	}{
		{"office", 0, false}, {a.Scope, time.Minute, false}, {a.Scope, -time.Minute, false}, {a.Scope, 0, true},
	} {
		observed.Scope = test.scope
		observed.Observed = time.Now().Add(-test.age)
		info, err := fleet.Inspect(t.Context(), a.Scope)
		if err != nil || (info.Modules != nil) != test.visible {
			t.Fatal(test, err)
		}
	}
	revoke = true
	if info, err := fleet.Inspect(t.Context(), a.Scope); err != pilot.ErrDenied || info.Modules != nil {
		t.Fatal("stale authorization", err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
