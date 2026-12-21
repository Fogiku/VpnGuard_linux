package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/events"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/authn"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleloader"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
)

// Lose the first receipt after the child has applied the event, before
// SQLite can advance its cursor. The next IPC call must acknowledge a repeat.
type loseReceipt struct{ *pilot.Owner }

func (l loseReceipt) DeliverNext(ctx context.Context, q store.Subscription, p events.Position, receive func(context.Context, store.Delivery) (events.Position, error)) (bool, error) {
	return l.Owner.DeliverNext(ctx, q, p, func(ctx context.Context, d store.Delivery) (events.Position, error) {
		n, err := receive(ctx, d)
		if err == nil {
			err = context.DeadlineExceeded
		}
		return n, err
	})
}

// Observe a durable commit without polling or making the worker await IPC.
type observedStream struct {
	*pilot.Owner
	delivered chan int64
}

func (s observedStream) DeliverNext(ctx context.Context, q store.Subscription, p events.Position, receive func(context.Context, store.Delivery) (events.Position, error)) (bool, error) {
	var seq int64
	ok, err := s.Owner.DeliverNext(ctx, q, p, func(ctx context.Context, d store.Delivery) (events.Position, error) {
		n, err := receive(ctx, d)
		seq = n.Sequence
		return n, err
	})
	if err == nil && ok {
		s.delivered <- seq
	}
	return ok, err
}

func TestManagedProbePolicyStream(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", bin, ".")
	build.Dir = "../../../modules/probe"
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("probe %v %s", err, out)
	}
	artifact, err := os.ReadFile(bin)
	must(err)
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: pub}}
	spec := manifest.NewV1("probe", "1.0.0", "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
	spec.Permissions = append(spec.Permissions, manifest.PolicyObserve)
	data, err := spec.Canonical()
	must(err)
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	loader, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	must(loader.Install(data, artifact, ed25519.Sign(key, data)))
	must(loader.Close())
	desired := modulehost.Desired{Profile: "home", Enabled: true, Generation: 7, ManifestSHA256: sha256.Sum256(data)}
	must(modulehost.CommitDesired(dir, 0, desired))

	role := authn.Role{Rights: pilot.ApplyPolicy | pilot.ViewProfile, RPC: map[string][]rpc.Method{"probe": {rpc.Start, rpc.Health, rpc.Stop, rpc.PolicyEvent, rpc.PolicySnapshot}}}
	auth, err := authn.New([]authn.Account{{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.Service, Name: "test", Profiles: map[string]authn.Role{"home": role}}})
	must(err)
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "issuer"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	must(err)
	defer listener.Close()
	peer, err := net.DialUnix("unix", nil, addr)
	must(err)
	defer peer.Close()
	conn, err := listener.AcceptUnix()
	must(err)
	session, err := auth.Bind(conn, time.Minute)
	must(err)
	defer session.Close()
	opts, p := lab(t)
	o, stop, done := startPilot(t, opts, p)
	defer func() { stop(); must(<-done) }()
	fleet, err := pilot.NewAuthorizedFleet(session.Access, o)
	must(err)
	commit := func(n int) string {
		t.Helper()
		cmd := fleetEdit(t, o, n-1)
		result, err := fleet.Submit(ctx, "home", pilot.Submission{Request: cmd.Request, Digest: cmd.Digest, Token: cmd.Token, Deadline: cmd.Deadline})
		must(err)
		r := <-result
		must(r.Err)
		return r.ID
	}
	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Second, MaxBackoff: time.Minute, MaxRestarts: 1}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "run", CorrelationID: "session"}
	start := func() *modulehost.Managed {
		t.Helper()
		m, err := modulehost.Resume(ctx, dir, trust, "home", policy, session.AuthorizeRPC, call)
		must(err)
		t.Cleanup(func() { must(m.Close()) })
		return m
	}
	limits := store.ReplayLimits{MaxEvents: 1, MaxBytes: 4096, MaxAge: time.Minute}
	m := start()
	id := commit(1)
	if _, err = m.DeliverNext(ctx, loseReceipt{o}, limits); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	ack, err := m.DeliverNext(ctx, o, limits)
	must(err)
	if !ack.Delivered || ack.Applied || ack.Position.EventID != id {
		t.Fatal(ack)
	}
	commit(2)
	id = commit(3)
	ack, err = m.DeliverNext(ctx, o, limits)
	must(err)
	if !ack.Applied || ack.Reason != store.EventLimit || ack.Position.EventID != id {
		t.Fatal(ack)
	}
	must(m.Stop(ctx, call))
	must(m.Close())
	m = start()
	ack, err = m.DeliverNext(ctx, o, limits)
	must(err)
	if !ack.Applied || ack.Reason != store.PositionGap || ack.Position.EventID != id {
		t.Fatal(ack)
	}
	observer := observedStream{o, make(chan int64, 2)}
	follow, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- m.Follow(follow, observer, limits) }()
	for _, n := range []int64{4, 5} {
		commit(int(n))
		select {
		case got := <-observer.delivered:
			if got != n {
				t.Fatal(got)
			}
		case err := <-ended:
			t.Fatal(err)
		case <-follow.Done():
			t.Fatal(follow.Err())
		}
	}
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	commit(6)
	must(auth.Replace(nil))
	if _, err = m.DeliverNext(ctx, o, limits); !errors.Is(err, store.ErrReadDenied) {
		t.Fatal(err)
	}
	if err = m.Check(ctx, call); !errors.Is(err, rpc.Denied) {
		t.Fatal(err)
	}
	must(m.Close())
	state, err := modulehost.LoadDesired(dir)
	must(err)
	if state.Running || state.Failures != 1 || state.RetryAfter.IsZero() {
		t.Fatal(state)
	}
}
