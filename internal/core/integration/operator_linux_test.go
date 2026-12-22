package integration

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"vpnguard/internal/core/authn"
	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
)

func operatorSession(t *testing.T, auth *authn.Authority) *authn.Session {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "operator"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	peer, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	c, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	s, err := auth.Bind(c, time.Minute)
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOperatorSessionRecovery(t *testing.T) {
	ctx := t.Context()
	g, db, rd, r := unresolvedGroup(t, 2)
	account := authn.Account{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.User, Name: "inspector", Profiles: map[string]authn.Role{"home": {Rights: pilot.ApplyPolicy | pilot.ViewProfile}}}
	auth, err := authn.New([]authn.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(db *store.Store, scope string) (*pilot.RecoveryOperator, error) {
		return pilot.NewRecoveryOperator(db, scope, rd.Epoch, rd.Executor, operatorSession(t, auth).Access)
	}
	if _, err = bind(db, "home"); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	account.Profiles["home"] = authn.Role{Rights: pilot.ViewProfile | pilot.ReadHistory | pilot.ReviewRecovery}
	for _, kind := range []authn.Kind{authn.Module, authn.Service} {
		account.Kind = kind
		if err = auth.Replace([]authn.Account{account}); !errors.Is(err, authn.ErrPolicy) {
			t.Fatal(kind, err)
		}
	}
	account.Kind = authn.User
	if err = auth.Replace([]authn.Account{account}); err != nil {
		t.Fatal(err)
	}
	if _, err = bind(db, "outside"); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	a, err := bind(db, "home")
	if err != nil {
		t.Fatal(err)
	}
	v, err := a.Review(ctx, r.ID)
	if err != nil || v.Decision().Action != multi.RequestCancel {
		t.Fatal(v, err)
	}
	if err = auth.Replace([]authn.Account{account}); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Confirm(ctx, v, v.Decision()); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	b, err := bind(db, "home")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Confirm(ctx, v, v.Decision()); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	v, err = b.Review(ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	altered := v.Decision()
	altered.Action = multi.ConfirmTarget
	if _, err = b.Confirm(ctx, v, altered); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	g.fault = "third"
	if _, err = b.Confirm(ctx, v, v.Decision()); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	g.fault = ""
	if h, err := b.History(ctx, r.ID); err != nil || len(h) != 0 {
		t.Fatal(h, err)
	}
	if phase, err := b.Confirm(ctx, v, v.Decision()); err != nil || phase != op.Compensating || len(g.undos) != 0 {
		t.Fatal(phase, err)
	}
	if _, err = b.Confirm(ctx, v, v.Decision()); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db = g.open(t)
	if recovered, err := g.recover(t, db); err != nil || recovered.Compensated != 1 {
		t.Fatal(recovered, err)
	}
	c, err := bind(db, "home")
	if err != nil {
		t.Fatal(err)
	}
	h, err := c.History(ctx, r.ID)
	if err != nil || len(h) != 1 || h[0].Actor != "user_inspector" || h[0].Action != string(multi.RequestCancel) || h[0].Phase != op.Compensating || h[0].GrantRevision != 3 || h[0].Epoch != rd.Epoch || h[0].Generation != r.Plan.Generation || h[0].At.Before(r.Updated) {
		t.Fatal(h, err)
	}
	after, err := db.Get(ctx, r.ID)
	if err != nil || !reflect.DeepEqual(after.Request, r.Request) {
		t.Fatal(after, err)
	}
}

type revokeOnSeal struct {
	multi.Executor
	revoked *bool
}

func (s revokeOnSeal) Seal(ctx context.Context, p recovery.Probe) (multi.Snapshot, error) {
	v, err := s.Executor.Seal(ctx, p)
	*s.revoked = true
	return v, err
}

func TestOperatorRechecksAfterInspection(t *testing.T) {
	_, db, rd, r := unresolvedGroup(t, 3)
	revoked := false
	source := func(scope string) (pilot.Access, bool) {
		return pilot.Access{Actor: "user_test", Scope: scope, Revision: 3, Expires: time.Now().Add(time.Minute), Rights: pilot.ViewProfile | pilot.ReviewRecovery}, !revoked
	}
	a, err := pilot.NewRecoveryOperator(db, rd.Scope, rd.Epoch, revokeOnSeal{rd.Executor, &revoked}, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.History(t.Context(), r.ID); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
	if _, err = a.Review(t.Context(), r.ID); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal(err)
	}
}

func TestOperatorConfirmGroup(t *testing.T) {
	for _, n := range []int{0, 3} {
		g, db, rd, r := unresolvedGroup(t, n)
		source := func(scope string) (pilot.Access, bool) {
			return pilot.Access{Actor: "user_test", Scope: scope, Revision: 1, Expires: time.Now().Add(time.Minute), Rights: pilot.ViewProfile | pilot.ReviewRecovery | pilot.ReadHistory}, true
		}
		a, err := pilot.NewRecoveryOperator(db, rd.Scope, rd.Epoch, rd.Executor, source)
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		v, err := a.Review(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := op.Compensated
		if n == 3 {
			want = op.Committed
		}
		if phase, err := a.Confirm(ctx, v, v.Decision()); err != nil || phase != want {
			t.Fatal(phase, err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
		db = g.open(t)
		h, err := db.OperatorHistory(ctx, "home", r.ID)
		if err != nil || len(h) != 1 || h[0].Phase != want || h[0].Action != string(v.Decision().Action) {
			t.Fatal(h, err)
		}
		if other, err := db.OperatorHistory(ctx, "other", r.ID); err != nil || len(other) > 0 {
			t.Fatal(other, err)
		}
	}
}
