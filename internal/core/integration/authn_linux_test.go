package integration

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/events"
	"vpnguard/internal/core/authn"
	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
)

func TestUnixSessionFleetAndSubscription(t *testing.T) {
	ctx := t.Context()
	opts, p := lab(t)
	o, stop, done := startPilot(t, opts, p)
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "local"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	role := authn.Role{Rights: pilot.ApplyPolicy | pilot.ViewProfile | pilot.ReadHistory, Events: true, Snapshots: true}
	account := authn.Account{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.User, Name: "test", Profiles: map[string]authn.Role{"home": role}}
	auth, err := authn.New([]authn.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	connect := func() *authn.Session {
		t.Helper()
		client, err := net.DialUnix("unix", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		server, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		session, err := auth.Bind(server, time.Minute)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}
	session := connect()
	f, err := pilot.NewAuthorizedFleet(session.Access, o)
	if err != nil {
		t.Fatal(err)
	}
	req := config.Request{Settings: pool(5), Reason: "actor=service_probe"}
	plan, err := f.Preview(ctx, "home", req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := pilot.Submission{Request: req, Digest: plan.Digest, Token: "one", Deadline: time.Now().Add(time.Minute)}
	reply, err := f.Submit(ctx, "home", cmd)
	if err != nil {
		t.Fatal(err)
	}
	result := <-reply
	if result.Phase != op.Committed || result.Err != nil {
		t.Fatal(result)
	}
	page, err := f.History(ctx, "home", 0, 1)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Change.Actor != "user_test" {
		t.Fatal(page, err)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Simulate disconnect/revocation during delivery. An acknowledgement
	// from the old session must not advance this consumer's durable cursor.
	sub, err := session.Subscription("home", store.ReplayLimits{MaxEvents: 1, MaxBytes: 4096, MaxAge: time.Minute})
	if err != nil || sub.Consumer != "user_test" {
		t.Fatal(sub.Consumer, err)
	}
	err = store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
		after := events.Position{ProfileID: "home"}
		called := false
		ok, err := db.DeliverNext(ctx, sub, after, func(_ context.Context, d store.Delivery) (events.Position, error) {
			called = true
			if d.Event == nil || d.Event.OperationID != result.ID {
				t.Fatal(d)
			}
			return d.Position(), auth.Replace(nil)
		})
		if ok || !called || !errors.Is(err, store.ErrReadDenied) {
			t.Fatal(ok, called, err)
		}
		if err := auth.Replace([]authn.Account{account}); err != nil {
			return err
		}
		fresh, err := connect().Subscription("home", sub.Limits)
		if err != nil {
			return err
		}
		ok, err = db.DeliverNext(ctx, fresh, after, func(_ context.Context, d store.Delivery) (events.Position, error) {
			if d.Event == nil || d.Event.OperationID != result.ID {
				t.Fatal("missed replay", d)
			}
			return d.Position(), nil
		})
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Submit(ctx, "home", cmd); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	if _, err = f.History(ctx, "home", 0, 1); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
}

// A profile rollback must not roll back its caller's identity or restore
// the privileges in effect when the source configuration was committed.
func TestProvisionedRestoreAfterRestart(t *testing.T) {
	ctx := t.Context()
	opts, p := lab(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	account := func(rights pilot.Rights) []authn.Account {
		return []authn.Account{{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.User, Name: "operator",
			Profiles: map[string]authn.Role{"home": {Rights: rights}}}}
	}
	const read = pilot.ViewProfile | pilot.ReadHistory
	const edit = read | pilot.ApplyPolicy
	r, err := authn.Provision(dir, account(edit))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "control"), Net: "unix"}
	l, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	connect := func(o *pilot.Owner) *pilot.AuthorizedFleet {
		t.Helper()
		client, err := net.DialUnix("unix", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		server, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { server.Close() })
		s, err := r.Bind(server, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		fleet, err := pilot.NewAuthorizedFleet(s.Access, o)
		if err != nil {
			t.Fatal(err)
		}
		return fleet
	}
	apply := func(f *pilot.AuthorizedFleet, cmd pilot.Submission) {
		t.Helper()
		ch, err := f.Submit(ctx, "home", cmd)
		if err != nil {
			t.Fatal(err)
		}
		if res := <-ch; res.Err != nil || res.Phase != op.Committed {
			t.Fatal(res)
		}
	}
	o, stop, done := startPilot(t, opts, p)
	f := connect(o)
	req := config.Request{Settings: pool(5), Reason: "capacity"}
	plan, err := f.Preview(ctx, "home", req)
	if err != nil {
		t.Fatal(err)
	}
	apply(f, pilot.Submission{Request: req, Digest: plan.Digest, Token: "first", Deadline: time.Now().Add(time.Minute)})
	if err := r.Update(1, account(read)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.History(ctx, "home", 0, 2); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	r, err = authn.OpenRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	o, stop, done = startPilot(t, opts, p)
	reader := connect(o)
	req, plan, err = reader.PreviewRestore(ctx, "home", 0, 1, "back to baseline")
	if err != nil || req.Settings != opts.Baseline {
		t.Fatal(req, err)
	}
	cmd := pilot.Submission{Request: req, Digest: plan.Digest, Token: "restore", Deadline: time.Now().Add(time.Minute)}
	if _, err := reader.Submit(ctx, "home", cmd); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	if _, err := reader.History(ctx, "other", 0, 2); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	if err := r.Update(2, account(edit)); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Submit(ctx, "home", cmd); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	writer := connect(o)
	apply(writer, cmd)
	apply(writer, cmd)
	h, err := writer.History(ctx, "home", 0, 3)
	if err != nil || len(h.Entries) != 2 || h.Watermark != 2 || h.Entries[1].Change.Actor != "user_operator" ||
		h.Entries[1].Change.Plan.Next != opts.Baseline || r.Revision() != 3 {
		t.Fatal(h, err)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	rec, err := p.Receipt(ctx)
	if err != nil || rec.Writes != 2 {
		t.Fatal(rec, err)
	}
}
