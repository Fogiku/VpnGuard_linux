package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vpnguard/contracts/events"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleloader"
	"vpnguard/internal/core/store"
)

// Hold a managed slot until the supervisor has canceled every affected
// reader. Cleanup of one slow reader must not delay fencing any other.
type pausedTrustReader struct {
	entered, canceled chan struct{}
	release, abort    <-chan struct{}
}

func (r pausedTrustReader) DeliverNext(ctx context.Context, _ store.Subscription, _ events.Position, _ func(context.Context, store.Delivery) (events.Position, error)) (bool, error) {
	close(r.entered)
	<-ctx.Done()
	close(r.canceled)
	select {
	case <-r.release:
	case <-r.abort:
	}
	return false, ctx.Err()
}

func TestTrustSupervisorDelivery(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", bin, ".")
	build.Dir = "../../../modules/probe"
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("probe %v %s", err, out)
	}
	artifact, err := os.ReadFile(bin)
	must(err)
	public, signer, err := ed25519.GenerateKey(nil)
	must(err)
	other, second, err := ed25519.GenerateKey(nil)
	must(err)
	keys := func() map[string]manifest.Key {
		return map[string]manifest.Key{"local": {Public: slices.Clone(public)}, "second": {Public: slices.Clone(other)}}
	}
	install := func(id, profile string, key ed25519.PrivateKey) string {
		t.Helper()
		dir := t.TempDir()
		must(os.Chmod(dir, 0700))
		spec := manifest.NewV1("probe", "1.0.0", id, artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
		spec.Permissions = append(spec.Permissions, manifest.PolicyObserve)
		data, err := spec.Canonical()
		must(err)
		loader, err := moduleloader.Open(dir, "probe", keys())
		must(err)
		must(loader.Install(data, artifact, ed25519.Sign(key, data)))
		must(loader.Close())
		must(modulehost.CommitDesired(dir, 0, modulehost.Desired{Profile: profile, Enabled: true, Generation: 1, ManifestSHA256: sha256.Sum256(data)}))
		return dir
	}
	home := install("local", "home", signer)
	work := install("local", "work", signer)
	guest := install("second", "guest", second)
	initial := keys()
	s, err := modulehost.NewTrustSupervisor(7, initial)
	must(err)
	t.Cleanup(func() { must(s.Close()) })
	initial["local"].Public[0]++
	delete(initial, "second")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Second, MaxBackoff: time.Minute}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "run", CorrelationID: "session"}
	allow := func(method rpc.Method, profile, id string) bool { return id == call.ModuleID }
	start := func(dir, profile string) *modulehost.Managed {
		t.Helper()
		m, err := s.Resume(ctx, dir, profile, policy, allow, call)
		must(err)
		return m
	}
	settled := func(dir string) {
		t.Helper()
		st, err := modulehost.LoadDesired(dir)
		must(err)
		if st.Running || st.Failures != 0 || !st.RetryAfter.IsZero() || st.Exhausted {
			t.Fatal("administrative withdrawal charged as crash", st)
		}
	}
	a, b, survivor := start(home, "home"), start(work, "work"), start(guest, "guest")
	for _, revision := range []uint64{6, 7, 9} {
		if err := s.UpdateTrust(revision, nil); !errors.Is(err, rpc.Conflict) || s.Revision() != 7 {
			t.Fatal("stale or skipped revision", revision, err)
		}
	}
	must(a.Check(ctx, call))
	must(b.Check(ctx, call))

	pause := func(m *modulehost.Managed, release <-chan struct{}) (<-chan struct{}, <-chan error) {
		t.Helper()
		r := pausedTrustReader{make(chan struct{}), make(chan struct{}), release, ctx.Done()}
		done := make(chan error, 1)
		go func() {
			_, err := m.DeliverNext(ctx, r, store.ReplayLimits{MaxEvents: 1, MaxBytes: 4096, MaxAge: time.Minute})
			done <- err
		}()
		wait(r.entered)
		return r.canceled, done
	}
	release := make(chan struct{})
	canceledA, doneA := pause(a, release)
	canceledB, doneB := pause(b, release)
	revoked := keys()
	revoked["local"] = manifest.Key{Public: public, Revoked: true}
	updated := make(chan error, 1)
	go func() { updated <- s.UpdateTrust(8, revoked) }()
	wait(canceledA)
	wait(canceledB)
	must(survivor.Check(ctx, call))
	if err := b.Stop(ctx, call); !errors.Is(err, rpc.Unavailable) {
		t.Fatal("revoked slot admitted Stop", err)
	}
	// A quick subsequent grant cannot resurrect either in-flight handle.
	grant := keys()
	must(s.UpdateTrust(9, grant))
	grant["local"].Public[0]++
	close(release)
	must(<-updated)
	for _, done := range []<-chan error{doneA, doneB} {
		if err := <-done; !errors.Is(err, manifest.ErrUntrusted) {
			t.Fatal("lost cause of withdrawal", err)
		}
	}
	if a.Status().Health != lifecycle.Stopped || b.Status().Health != lifecycle.Stopped {
		t.Fatal("returned before both children were reaped")
	}
	settled(home)
	settled(work)
	fresh := start(home, "home")
	must(fresh.Stop(ctx, call))
	must(fresh.Close())

	// Pause before registration, after Resume took its first snapshot.
	// The package must never reach the second authorization at Start.
	entered, proceed := make(chan struct{}), make(chan struct{})
	starts := 0
	launch := make(chan error, 1)
	go func() {
		_, err := s.Resume(ctx, home, "home", policy, func(method rpc.Method, _, _ string) bool {
			if method == rpc.Start {
				starts++
				if starts == 1 {
					close(entered)
					select {
					case <-proceed:
					case <-ctx.Done():
					}
				}
			}
			return true
		}, call)
		launch <- err
	}()
	wait(entered)
	must(s.UpdateTrust(10, revoked))
	close(proceed)
	if err := <-launch; !errors.Is(err, manifest.ErrUntrusted) || starts != 1 {
		t.Fatal("launched with an obsolete snapshot", err, starts)
	}
	settled(home)
	if _, err := s.Resume(ctx, home, "home", policy, allow, call); !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal("fresh launch ignored revocation", err)
	}
	must(s.UpdateTrust(11, keys()))

	// Close during the initial health check, with another profile busy.
	// The registered child must be fenced even before Resume returns.
	health, finish := make(chan struct{}), make(chan struct{})
	go func() {
		checks := 0
		_, err := s.Resume(ctx, home, "home", policy, func(method rpc.Method, _, _ string) bool {
			if method == rpc.Health {
				checks++
				if checks == 2 {
					close(health)
					select {
					case <-finish:
					case <-ctx.Done():
					}
				}
			}
			return true
		}, call)
		launch <- err
	}()
	wait(health)
	revoking, done := pause(survivor, finish)
	go func() { updated <- s.Close() }()
	wait(revoking)
	if err := s.UpdateTrust(12, keys()); !errors.Is(err, rpc.Unavailable) {
		t.Fatal("closed supervisor accepted policy", err)
	}
	close(finish)
	must(<-updated)
	must(s.Close())
	for _, result := range []<-chan error{done, launch} {
		if err := <-result; !errors.Is(err, manifest.ErrUntrusted) {
			t.Fatal("close did not fence registered instance", err)
		}
	}
	if _, err := s.Resume(ctx, home, "home", policy, allow, call); !errors.Is(err, rpc.Unavailable) {
		t.Fatal("closed supervisor accepted launch", err)
	}
	settled(home)
	settled(guest)
}
