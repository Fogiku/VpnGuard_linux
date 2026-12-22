package integration

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
)

func sessionFleet(t *testing.T, source pilot.AccessSource, owners ...*pilot.Owner) *pilot.AuthorizedFleet {
	t.Helper()
	f, err := pilot.NewAuthorizedFleet(source, owners...)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPilotAuthorizedFleetSessions(t *testing.T) {
	a, first, b, second := twoPools(t)
	x, y := member(t, a, first), member(t, b, second)
	stop, done := startFleet(t, x, y)
	ctx := t.Context()
	home := pilot.Access{Scope: a.Scope, Actor: "operator-a", Revision: 9, Expires: time.Now().Add(time.Minute), Rights: pilot.ViewProfile | pilot.ReadHistory | pilot.ApplyPolicy}
	office := home
	office.Scope, office.Rights = b.Scope, pilot.ViewProfile
	f := sessionFleet(t, func(scope string) (pilot.Access, bool) {
		if scope == a.Scope {
			return home, true
		}
		return office, true
	}, x, y)
	if s, err := f.Status(ctx, b.Scope); err != nil || !s.Ready {
		t.Fatal(s, err)
	}
	req := config.Request{Reason: "actor=admin", Settings: pool(4)}
	preview, err := f.Preview(ctx, a.Scope, req)
	if err != nil {
		t.Fatal(err)
	}
	sub := pilot.Submission{Token: "admin", Request: req, Digest: preview.Digest, Deadline: home.Expires}
	for _, scope := range []string{b.Scope, "missing"} {
		if ch, err := f.Submit(ctx, scope, sub); !errors.Is(err, pilot.ErrDenied) || ch != nil {
			t.Fatal(ch, err)
		}
		if page, err := f.History(ctx, scope, 0, 1); !errors.Is(err, pilot.ErrDenied) || len(page.Entries) != 0 {
			t.Fatal(page, err)
		}
		if _, _, err := f.PreviewRestore(ctx, scope, 0, 1, "restore"); !errors.Is(err, pilot.ErrDenied) {
			t.Fatal(err)
		}
	}
	apply := func(f *pilot.AuthorizedFleet) pilot.Result {
		ch, err := f.Submit(ctx, a.Scope, sub)
		if err != nil {
			t.Fatal(err)
		}
		return <-ch
	}
	committed := apply(f)
	if committed.Err != nil || committed.Phase != op.Committed {
		t.Fatal(committed)
	}
	if r := apply(f); r.Err != nil || r.ID != committed.ID || !r.Replay {
		t.Fatal(r)
	}
	// Another authenticated actor cannot use the same token to obtain
	// the first actor's result, even with an identical candidate.
	other := home
	other.Actor = "admin"
	admin := sessionFleet(t, func(string) (pilot.Access, bool) { return other, true }, x, y)
	if r := apply(admin); !errors.Is(r.Err, config.ErrConflict) || r.ID != "" || r.Replay {
		t.Fatal(r)
	}
	if _, err := admin.Status(ctx, b.Scope); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal("wrong-scope grant", err)
	}
	page, err := f.History(ctx, a.Scope, 0, 2)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Change.Actor != home.Actor || page.Entries[0].Change.Reason != req.Reason {
		t.Fatal(page, err)
	}
	if req, plan, err := f.PreviewRestore(ctx, a.Scope, 0, 1, "restore"); err != nil || plan.Next != a.Baseline || req.ExpectedRevision != 1 {
		t.Fatal(req, plan, err)
	}
	// Revoke while an authorized read is in flight. Its contents and
	// watermark must not escape to the now unauthorized caller.
	var calls atomic.Int32
	revoked := sessionFleet(t, func(string) (pilot.Access, bool) { return home, calls.Add(1) == 1 }, x)
	if page, err := revoked.History(ctx, a.Scope, 0, 1); !errors.Is(err, pilot.ErrDenied) || page.Watermark != 0 || len(page.Entries) != 0 {
		t.Fatal(page, err)
	}
	if ch, err := revoked.Submit(ctx, a.Scope, sub); !errors.Is(err, pilot.ErrDenied) || ch != nil {
		t.Fatal(ch, err)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i, p := range []pilot.Executor{first, second} {
		scope, want := a.Scope, pool(4)
		if i == 1 {
			scope, want = b.Scope, b.Baseline
		}
		if v, err := p.Inspect(ctx, scope); err != nil || v.Actual != want {
			t.Fatal(v, err)
		}
	}
}

func TestPilotAuthorizedQueueRevocation(t *testing.T) {
	opts, p := lab(t)
	opts.Queue = 5
	entered, release := make(chan struct{}), make(chan struct{})
	slow := faults{Pool: p, apply: func(ctx context.Context, c pilot.Change) error {
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return p.Apply(ctx, c)
		}
	}}
	o, stop, done := startPilot(t, opts, slow)
	ctx := t.Context()
	cmd := edit(t, o)
	base := pilot.Access{Actor: cmd.Actor, Scope: opts.Scope, Revision: 7, Rights: pilot.ApplyPolicy, Expires: cmd.Deadline}
	var withdrawn atomic.Bool
	session := sessionFleet(t, func(string) (pilot.Access, bool) { return base, !withdrawn.Load() }, o)
	active, err := session.Submit(ctx, opts.Scope, pilot.Submission{Request: cmd.Request, Digest: cmd.Digest, Token: cmd.Token, Deadline: cmd.Deadline})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case r := <-active:
		t.Fatal(r)
	}
	// A genuine second edit would be valid when the first one finishes.
	req := config.Request{ExpectedRevision: 1, Reason: "next", Settings: pool(6)}
	m, err := config.New(opts.Scope, config.Revision{Number: 1, Settings: cmd.Request.Settings})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := m.Preview(req)
	if err != nil {
		t.Fatal(err)
	}
	in := pilot.Submission{Request: req, Digest: plan.Digest, Token: "next", Deadline: cmd.Deadline}
	withdrawn.Store(true)
	var replies []<-chan pilot.Result
	for _, kind := range []string{"revoked", "actor", "rights", "regrant", "expired"} {
		var current atomic.Pointer[pilot.Access]
		current.Store(&base)
		f := sessionFleet(t, func(scope string) (pilot.Access, bool) {
			if g := current.Load(); g != nil {
				return *g, true
			}
			return pilot.Access{}, false
		}, o)
		proposal := in
		if kind == "revoked" {
			proposal = pilot.Submission{Request: cmd.Request, Digest: cmd.Digest, Token: cmd.Token, Deadline: cmd.Deadline}
		}
		ch, err := f.Submit(ctx, opts.Scope, proposal)
		if err != nil {
			t.Fatal(err)
		}
		replies = append(replies, ch)
		changed := base
		switch kind {
		case "revoked":
			current.Store(nil)
			continue
		case "actor":
			changed.Actor = "someone-else"
		case "rights":
			changed.Rights = pilot.ViewProfile
		case "regrant":
			changed.Revision++
		case "expired":
			changed.Expires = time.Now().Add(-time.Minute)
		}
		current.Store(&changed)
	}
	close(release)
	if r := <-active; !errors.Is(r.Err, pilot.ErrDenied) || r.Phase != "" || r.ID != "" {
		t.Fatal(r)
	}
	if status := o.Status(); status.Phase != op.Committed || status.ID == "" {
		t.Fatal(status)
	}
	for i, ch := range replies {
		if r := <-ch; !errors.Is(r.Err, pilot.ErrDenied) || r.Replay || r.ID != "" {
			t.Fatal(i, r)
		}
	}
	if page, err := o.History(ctx, 0, 2); err != nil || page.Watermark != 1 || len(page.Entries) != 1 {
		t.Fatal(page, err)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r, err := p.Receipt(ctx); err != nil || r.Writes != 1 {
		t.Fatal(r, err)
	}
}
