package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"vpnguard/contracts/events"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleloader"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
)

type slotReceipt struct {
	key    string
	seq    int64
	reason store.ResyncReason
	lost   bool
}

type slotStream struct {
	*pilot.Owner
	acks chan slotReceipt
	drop atomic.Bool
}

func (s *slotStream) DeliverNext(ctx context.Context, q store.Subscription, after events.Position, receive func(context.Context, store.Delivery) (events.Position, error)) (bool, error) {
	var r slotReceipt
	ok, err := s.Owner.DeliverNext(ctx, q, after, func(ctx context.Context, d store.Delivery) (events.Position, error) {
		p, err := receive(ctx, d)
		if err == nil {
			r = slotReceipt{q.Consumer, p.Sequence, d.Reason, s.drop.Swap(false)}
			if r.lost {
				// The child applied the event, but the reply never made it
				// back to the transaction advancing this mailbox.
				return events.Position{}, rpc.Timeout
			}
		}
		return p, err
	})
	if ok || r.lost {
		select {
		case s.acks <- r:
		case <-ctx.Done():
		}
	}
	return ok, err
}

func TestGroupPolicyStream(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	build := func(dir string) []byte {
		t.Helper()
		bin := filepath.Join(t.TempDir(), "probe")
		cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", bin, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("probe %v %s", err, out)
		}
		data, err := os.ReadFile(bin)
		must(err)
		return data
	}
	probe, broken := build("../../../modules/probe"), build("../moduletest/testdata/unhealthy")
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: pub}}
	sup, err := modulehost.NewTrustSupervisor(1, trust)
	must(err)
	defer func() { must(sup.Close()) }()
	var denySnapshot atomic.Bool
	install := func(id string, artifact []byte, observe bool, deps ...string) modulehost.Registration {
		t.Helper()
		dir, secret := t.TempDir(), t.TempDir()
		must(os.Chmod(dir, 0700))
		must(os.Chmod(secret, 0700))
		spec := manifest.NewV1("probe", "1.0.0", "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
		if observe {
			spec.Permissions = append(spec.Permissions, manifest.PolicyObserve)
		}
		data, err := spec.Canonical()
		must(err)
		l, err := moduleloader.Open(dir, "probe", trust)
		must(err)
		must(l.Install(data, artifact, ed25519.Sign(key, data)))
		must(l.Close())
		must(modulehost.CommitDesired(dir, 0, modulehost.Desired{Profile: "home", Enabled: true, Generation: 1, ManifestSHA256: sha256.Sum256(data)}))
		cred, err := modulehost.InstallCredential(secret, "home")
		must(err)
		return modulehost.Registration{ID: id, Requires: deps, Config: modulehost.ServiceConfig{
			Directory: dir, Credential: cred, Profile: "home", Supervisor: sup,
			Call:   lifecycle.Call{ModuleID: "probe", OperationID: "run", CorrelationID: "session"},
			Policy: lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: 10 * time.Millisecond, MaxBackoff: time.Second, MaxRestarts: 2},
			Allow: func(m rpc.Method, profile, module string) bool {
				return profile == "home" && module == "probe" && !(id == "client" && m == rpc.PolicySnapshot && denySnapshot.Load())
			},
		}}
	}
	provider := install("provider", broken, false)
	client := install("client", probe, true, "provider")
	other := install("other", probe, true)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	opts, pool := lab(t)
	o, stop, done := startPilot(t, opts, pool)
	defer func() {
		if done != nil {
			stop()
			must(<-done)
		}
	}()
	commit := func(rev int) {
		t.Helper()
		must((<-submit(t, o, fleetEdit(t, o, rev))).Err)
	}
	limits := store.ReplayLimits{MaxEvents: 4, MaxBytes: 4096, MaxAge: time.Minute}
	start := func(entries ...modulehost.Registration) *modulehost.Group {
		t.Helper()
		g, err := modulehost.DiscoverPilot(ctx, "home", entries)
		must(err)
		t.Cleanup(func() { must(g.Close()) })
		must(g.Start(ctx))
		return g
	}
	type reader struct {
		source *slotStream
		done   chan error
	}
	follow := func(g *modulehost.Group, id string, drop bool) reader {
		r := reader{&slotStream{Owner: o, acks: make(chan slotReceipt, 4)}, make(chan error, 1)}
		r.source.drop.Store(drop)
		go func() { r.done <- g.Follow(ctx, id, r.source, limits) }()
		return r
	}
	expect := func(r reader, seq int64, reason store.ResyncReason, lost bool) string {
		t.Helper()
		select {
		case got := <-r.source.acks:
			if got.seq != seq || got.reason != reason || got.lost != lost {
				t.Fatalf("want %d %q lost=%t, got %+v", seq, reason, lost, got)
			}
			return got.key
		case err := <-r.done:
			t.Fatalf("pump exited: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return ""
	}
	ended := func(r reader, want error) {
		t.Helper()
		select {
		case err := <-r.done:
			if !errors.Is(err, want) {
				t.Fatalf("got %v want %v", err, want)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	g := start(provider, client, other)
	if err := g.Follow(ctx, "provider", o, limits); !errors.Is(err, rpc.Denied) {
		t.Fatalf("unsigned permission: %v", err)
	}
	commit(0)
	a, b := follow(g, "client", false), follow(g, "other", false)
	ka, kb := expect(a, 1, "", false), expect(b, 1, "", false)
	if ka == kb {
		t.Fatal("two installations shared a cursor")
	}
	if err := g.Follow(ctx, "client", o, limits); !errors.Is(err, rpc.Conflict) {
		t.Fatal(err)
	}
	// The provider crashes on its first periodic health request.
	must(g.Check(ctx))
	if expect(a, 1, store.PositionGap, false) != ka {
		t.Fatal("new cursor after restart")
	}
	commit(1)
	expect(a, 2, "", false)
	expect(b, 2, "", false)
	if status := g.Status(); status[0].Starts != 2 || status[1].Starts != 2 || status[2].Starts != 1 {
		t.Fatal(status)
	}
	must(g.Stop(ctx))
	ended(a, rpc.Unavailable)
	ended(b, rpc.Unavailable)

	// Without a first durable ACK, restart must replay the original event
	// rather than skip to the next sequence or send a gap snapshot.
	fresh := install("fresh", probe, true)
	g = start(fresh)
	readerFresh := follow(g, "fresh", true)
	keyFresh := expect(readerFresh, 1, "", true)
	must(g.Check(ctx))
	if expect(readerFresh, 1, "", false) != keyFresh {
		t.Fatal("first receipt changed stream")
	}
	expect(readerFresh, 2, "", false)
	must(g.Stop(ctx))
	ended(readerFresh, rpc.Unavailable)

	// Reopen SQLite and the same installations, now without a dependency.
	stop()
	err = <-done
	done = nil
	must(err)
	o, stop, done = startPilot(t, opts, pool)
	client.Requires = nil
	g = start(other, client)
	denySnapshot.Store(true)
	ended(follow(g, "client", false), store.ErrReadDenied)
	denySnapshot.Store(false)
	a, b = follow(g, "client", false), follow(g, "other", false)
	if expect(a, 2, store.PositionGap, false) != ka || expect(b, 2, store.PositionGap, false) != kb {
		t.Fatal("cursor changed after cold boot")
	}
	a.source.drop.Store(true)
	commit(2)
	expect(a, 3, "", true)
	expect(b, 3, "", false)
	commit(3)
	expect(b, 4, "", false)
	must(g.Check(ctx))
	expect(a, 4, store.PositionGap, false)
	if status := g.Status(); status[0].Starts != 2 || status[0].LastFailure != rpc.Timeout || status[1].Starts != 1 {
		t.Fatal(status)
	}
	commit(4)
	expect(a, 5, "", false)
	expect(b, 5, "", false)
	// Revocation must also interrupt idle subscribers without a new event
	// or a periodic health check.
	must(sup.UpdateTrust(2, nil))
	ended(a, manifest.ErrUntrusted)
	ended(b, manifest.ErrUntrusted)
	must(g.Close())
}
