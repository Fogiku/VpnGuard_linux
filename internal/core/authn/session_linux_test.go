package authn

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
)

func pair(t *testing.T, kind int) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	open := func(fd int) *net.UnixConn {
		file := os.NewFile(uintptr(fd), "peer")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn.(*net.UnixConn)
	}
	return open(fds[0]), open(fds[1])
}

func local(kind Kind, role Role) Account {
	return Account{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: kind, Name: "probe", Profiles: map[string]Role{"home": role}}
}

func TestUnixSessionRejectsWrongPeer(t *testing.T) {
	account := local(User, Role{Rights: pilot.ViewProfile})
	conn, client := pair(t, unix.SOCK_STREAM)
	for _, change := range []string{"uid", "gid", "unmapped"} {
		bad := account
		switch change {
		case "uid":
			bad.UID++
		case "gid":
			bad.GID++
		}
		accounts := []Account{bad}
		if change == "unmapped" {
			accounts = nil
		}
		a, err := New(accounts)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := a.Bind(conn, time.Minute); !errors.Is(err, ErrDenied) || s != nil {
			t.Fatal(change, err)
		}
	}
	a, err := New([]Account{account})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Bind(conn, 0); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	dgram, _ := pair(t, unix.SOCK_DGRAM)
	client.Close()
	for _, invalid := range []*net.UnixConn{nil, dgram, conn} {
		if s, err := a.Bind(invalid, time.Minute); !errors.Is(err, ErrDenied) || s != nil {
			t.Fatal(err)
		}
	}
}

type healthOnly struct{ rpc.Module }

func (healthOnly) Health(_ context.Context, r rpc.Request) (rpc.Ready, error) {
	return rpc.Ready{Generation: r.Generation}, nil
}

func TestUnixSessionPolicyReload(t *testing.T) {
	role := Role{Rights: pilot.ViewProfile, Events: true, RPC: map[string][]rpc.Method{"probe": {rpc.Health}}}
	account := local(Service, role)
	a, err := New([]Account{account})
	if err != nil {
		t.Fatal(err)
	}
	role.RPC["probe"][0] = rpc.Stop
	delete(account.Profiles, "home")
	conn, client := pair(t, unix.SOCK_STREAM)
	if _, err = client.Write([]byte("admin")); err != nil {
		t.Fatal(err)
	}
	s, err := a.Bind(conn, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	access, ok := s.Access("home")
	if !ok || access.Actor != "service_probe" || access.Rights != pilot.ViewProfile {
		t.Fatal(access)
	}
	if _, ok := s.Access("other"); ok {
		t.Fatal("cross-profile access")
	}
	var msg [5]byte
	if _, err = io.ReadFull(conn, msg[:]); err != nil || string(msg[:]) != "admin" {
		t.Fatal(err)
	}
	q, err := s.Subscription("home", store.ReplayLimits{})
	ctx := t.Context()
	if err != nil || !q.Allowed(ctx, q.Consumer, q.Profile, false) || q.Allowed(ctx, q.Consumer, q.Profile, true) ||
		q.Allowed(ctx, "another", q.Profile, false) || q.Allowed(ctx, q.Consumer, "other", false) {
		t.Fatal(err)
	}
	c, err := rpc.NewClient("probe", "home", healthOnly{}, time.Second, s.AuthorizeRPC)
	if err != nil {
		t.Fatal(err)
	}
	req := rpc.Request{APIVersion: 1, ProfileID: "home", ModuleID: "probe", OperationID: "op", CorrelationID: "co", Generation: 1}
	if _, err = c.Health(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err = c.Stop(ctx, req); !errors.Is(err, rpc.Denied) {
		t.Fatal(err)
	}
	if err = a.Replace([]Account{account, account}); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
	if _, ok := s.Access("home"); !ok {
		t.Fatal("invalid update replaced policy")
	}
	if err = a.Replace(nil); err != nil {
		t.Fatal(err)
	}
	if err = a.Replace([]Account{local(Service, Role{Rights: pilot.ViewProfile, Events: true, RPC: map[string][]rpc.Method{"probe": {rpc.Health}}})}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Access("home"); ok || q.Allowed(ctx, q.Consumer, q.Profile, false) {
		t.Fatal("stale authorization")
	}
	if _, err = c.Health(ctx, req); !errors.Is(err, rpc.Denied) {
		t.Fatal(err)
	}
}

func TestUnixSessionLiveness(t *testing.T) {
	a, err := New([]Account{local(User, Role{Rights: pilot.ReadHistory})})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"expired", "close", "disconnect", "half-close"} {
		conn, client := pair(t, unix.SOCK_STREAM)
		s, err := a.Bind(conn, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s.Access("home"); !ok {
			t.Fatal("not granted")
		}
		switch kind {
		case "expired":
			s.expires = time.Now()
		case "close":
			err = s.Close()
		case "disconnect":
			err = client.Close()
		case "half-close":
			err = client.CloseWrite()
		}
		if _, ok := s.Access("home"); ok || err != nil {
			t.Fatal(kind, err)
		}
	}
}

func TestUnixModuleProjection(t *testing.T) {
	for _, role := range []Role{
		{Rights: pilot.ViewProfile}, {Events: true}, {Snapshots: true},
		{RPC: map[string][]rpc.Method{"another": {rpc.PolicyEvent}}},
		{RPC: map[string][]rpc.Method{"probe": {rpc.Start}}},
		{RPC: map[string][]rpc.Method{"probe": {rpc.PolicyEvent, rpc.PolicyEvent}}},
		{RPC: map[string][]rpc.Method{"probe": {"anything"}}},
	} {
		if _, err := New([]Account{local(Module, role)}); !errors.Is(err, ErrPolicy) {
			t.Fatal(role, err)
		}
	}
	a, err := New([]Account{local(Module, Role{RPC: map[string][]rpc.Method{"probe": {rpc.PolicyEvent}}})})
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := pair(t, unix.SOCK_STREAM)
	s, err := a.Bind(conn, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !s.AuthorizeRPC(rpc.PolicyEvent, "home", "probe") || s.AuthorizeRPC(rpc.PolicySnapshot, "home", "probe") ||
		s.AuthorizeRPC(rpc.PolicyEvent, "other", "probe") || s.AuthorizeRPC(rpc.PolicyEvent, "home", "other") {
		t.Fatal("projection authorization")
	}
	if _, ok := s.Access("home"); ok {
		t.Fatal("direct policy access")
	}
	if _, err = s.Subscription("home", store.ReplayLimits{}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}

func TestPeerPollInterrupted(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		event    int16
		want     bool
		attempts int
	}{
		{"signal", nil, 0, true, 2},
		{"half-closed", nil, unix.POLLRDHUP, false, 2},
		{"closed", nil, unix.POLLHUP, false, 2},
		{"invalid", unix.EBADF, 0, false, 2},
		{"persistent", unix.EINTR, 0, false, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := peerConnected(7, func(fds []unix.PollFd, timeout int) (int, error) {
				calls++
				if len(fds) != 1 || fds[0] != (unix.PollFd{Fd: 7, Events: unix.POLLRDHUP}) || timeout != 0 {
					t.Fatal("invalid retry", fds, timeout)
				}
				if calls == 1 {
					fds[0].Revents = unix.POLLERR
					return -1, unix.EINTR
				}
				if tc.event != 0 {
					fds[0].Revents = tc.event
					return 1, nil
				}
				return 0, tc.err
			})
			if got != tc.want || calls != tc.attempts {
				t.Fatal(got, calls)
			}
		})
	}
}
