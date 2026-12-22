package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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

func TestSubscriberCrashBeforeIPCAcknowledgement(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", bin, "./testdata/beforeack")
	build.Dir = "../../../modules/probe"
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build crash fixture: %v %s", err, out)
	}
	artifact, err := os.ReadFile(bin)
	must(err)
	pub, priv, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: pub}}
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	spec := manifest.NewV1("probe", "1.0.0", "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
	spec.Permissions = append(spec.Permissions, manifest.PolicyObserve)
	data, err := spec.Canonical()
	must(err)
	loader, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	must(loader.Install(data, artifact, ed25519.Sign(priv, data)))
	must(loader.Close())
	desired := modulehost.Desired{Profile: "home", Enabled: true, Generation: 7, ManifestSHA256: sha256.Sum256(data)}
	must(modulehost.CommitDesired(dir, 0, desired))

	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Millisecond, MaxBackoff: time.Second, MaxRestarts: 1}
	allow := func(_ rpc.Method, profile, id string) bool {
		return profile == "home" && id == "probe"
	}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "crash-before-ack", CorrelationID: "session"}
	start := func() *modulehost.Managed {
		t.Helper()
		m, err := modulehost.Resume(ctx, dir, trust, "home", policy, allow, call)
		must(err)
		t.Cleanup(func() { must(m.Close()) })
		return m
	}
	opts, pool := lab(t)
	o, stop, done := startPilot(t, opts, pool)
	shutdown := func() {
		if done != nil {
			stop()
			err := <-done
			done = nil
			must(err)
		}
	}
	defer shutdown()
	commit := func(revision int) events.Position {
		t.Helper()
		r := <-submit(t, o, fleetEdit(t, o, revision))
		must(r.Err)
		return events.Position{ProfileID: "home", Sequence: int64(revision + 1), EventID: r.ID}
	}
	limits := store.ReplayLimits{MaxEvents: 4, MaxBytes: 4096, MaxAge: time.Minute}
	// The second consumer has its own cursor and no snapshot privilege.
	audit := store.Subscription{Consumer: "audit", Profile: "home", Limits: limits,
		Allowed: func(_ context.Context, id, profile string, snapshot bool) bool {
			return id == "audit" && profile == "home" && !snapshot
		}}
	cursor := events.Position{ProfileID: "home"}
	readAudit := func(want events.Position) {
		t.Helper()
		ok, err := o.DeliverNext(ctx, audit, cursor, func(_ context.Context, d store.Delivery) (events.Position, error) {
			if d.Event == nil || d.Position() != want {
				t.Fatalf("unexpected audit delivery: %+v", d)
			}
			next, apply, err := cursor.Advance(*d.Event)
			if err != nil || !apply {
				t.Fatalf("audit duplicate or gap: %+v %v", d, err)
			}
			return next, nil
		})
		must(err)
		if ok != (want.Sequence != 0) {
			t.Fatalf("audit delivery=%v, expected %+v", ok, want)
		}
		if ok {
			cursor = want
		}
	}

	first := commit(0)
	m := start()
	// The signed test child exits only after the SDK has applied the first
	// event, before writing even the frame header for its acknowledgement.
	if got, err := m.DeliverNext(ctx, o, limits); !errors.Is(err, rpc.Unavailable) || got != (modulehost.DeliveryResult{}) {
		t.Fatalf("crashed subscriber acknowledged delivery: %+v %v", got, err)
	}
	if err := m.Check(ctx, call); !errors.Is(err, rpc.Unavailable) {
		t.Fatal("dead child still ready", err)
	}
	must(m.Close())
	state, err := modulehost.LoadDesired(dir)
	must(err)
	if state.Failures != 1 || state.Running || state.Exhausted || state.Desired != desired {
		t.Fatal(state)
	}
	readAudit(first)
	second := commit(1)
	readAudit(second)

	// Reopen SQLite before retrying. The audit cursor survived, but neither
	// the failed consumer nor the dispatcher's outbox can skip event one.
	shutdown()
	o, stop, done = startPilot(t, opts, pool)
	readAudit(events.Position{})
	if wait := time.Until(state.RetryAfter); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	call.OperationID = "restart"
	m = start()
	// The replacement rebuilds its volatile projection from event one.
	// Now lose the successful IPC response on the way to SQLite. Retrying
	// within the same process must confirm the position without reapplying.
	if got, err := m.DeliverNext(ctx, loseReceipt{o}, limits); !errors.Is(err, context.DeadlineExceeded) || got != (modulehost.DeliveryResult{}) {
		t.Fatal(got, err)
	}
	next := func(want modulehost.DeliveryResult) {
		t.Helper()
		got, err := m.DeliverNext(ctx, o, limits)
		if err != nil || got != want {
			t.Fatalf("probe received %+v, expected %+v: %v", got, want, err)
		}
	}
	next(modulehost.DeliveryResult{Delivered: true, Position: first})
	next(modulehost.DeliveryResult{Delivered: true, Applied: true, Position: second})
	next(modulehost.DeliveryResult{Position: second})
	must(m.Stop(ctx, call))
	must(m.Close())

	// Once the cursor is durable, a new empty projection needs a snapshot.
	// Both consumers then advance independently from the recovered position.
	call.OperationID = "resume"
	m = start()
	next(modulehost.DeliveryResult{Delivered: true, Applied: true, Position: second, Reason: store.PositionGap})
	third := commit(2)
	next(modulehost.DeliveryResult{Delivered: true, Applied: true, Position: third})
	readAudit(third)
	readAudit(events.Position{})
	must(m.Stop(ctx, call))
	must(m.Close())
}
