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
