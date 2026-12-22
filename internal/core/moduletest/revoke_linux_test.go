package moduletest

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

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleloader"
)

func TestManagedProbeRevalidateTrust(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", bin, ".")
	build.Dir = "../../../modules/probe"
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("probe: %v %s", err, out)
	}
	artifact, err := os.ReadFile(bin)
	must(err)
	public, private, err := ed25519.GenerateKey(nil)
	must(err)
	other, otherKey, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: public}}
	spec := manifest.NewV1("probe", "1.0.0", "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
	data, err := spec.Canonical()
	must(err)
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	loader, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	must(loader.Install(data, artifact, ed25519.Sign(private, data)))
	must(loader.Close())
	want := modulehost.Desired{Profile: "home", Enabled: true, ManifestSHA256: sha256.Sum256(data), Generation: 1}
	must(modulehost.CommitDesired(dir, 0, want))
	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Nanosecond, MaxBackoff: time.Second, MaxRestarts: 1}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "run", CorrelationID: "session"}
	stops := 0
	var checking, release chan struct{}
	allow := func(method rpc.Method, p, id string) bool {
		if method == rpc.Health && checking != nil {
			close(checking)
			<-release
		}
		if method == rpc.Stop {
			stops++
		}
		return p == want.Profile && id == call.ModuleID
	}
	start := func() *modulehost.Managed {
		t.Helper()
		m, err := modulehost.Resume(ctx, dir, trust, want.Profile, policy, allow, call)
		must(err)
		t.Cleanup(func() { must(m.Close()) })
		return m
	}

	// Charge a real unfinished attempt first. Revocation must neither reset
	// that failure nor exhaust the remaining retry.
	must(start().Close())
	for _, keys := range []map[string]manifest.Key{
		{"local": {Public: public, Revoked: true}},
		{"other": {Public: public}},
		{"local": {Public: other}},
		{"local": {Public: public[:1]}},
		nil,
	} {
		m := start()
		must(m.RevalidateTrust(map[string]manifest.Key{"local": {Public: public}, "other": {Public: other, Revoked: true}}))
		must(m.Check(ctx, call))
		if err := m.RevalidateTrust(keys); !errors.Is(err, manifest.ErrUntrusted) {
			t.Fatal("invalid signing policy accepted", err)
		}
		if st := m.Status(); st.Health != lifecycle.Stopped || st.Failures != 1 || st.Exhausted || stops != 0 {
			t.Fatal("unexpected revocation outcome", st, stops)
		}
		for _, err := range []error{m.Check(ctx, call), m.Stop(ctx, call), m.RevalidateTrust(trust)} {
			if !errors.Is(err, rpc.Unavailable) {
				t.Fatal("stale handle admitted", err)
			}
		}
		// Revocation has already released both locks and settled the attempt.
		before, err := modulehost.LoadDesired(dir)
		must(err)
		if before.Desired != want || before.Running || before.Failures != 1 || before.Exhausted || !before.RetryAfter.IsZero() {
			t.Fatal(before)
		}
		if next, err := modulehost.Resume(ctx, dir, keys, want.Profile, policy, allow, call); next != nil || !errors.Is(err, manifest.ErrUntrusted) {
			t.Fatal("resumed untrusted package", err)
		}
		must(m.Close())
		after, err := modulehost.LoadDesired(dir)
		must(err)
		if after != before {
			t.Fatal("budget changed", before, after)
		}
	}

	// Pause an in-flight check at the authorization boundary. Revocation
	// fences new requests before waiting for this check to leave the slot.
	busy := start()
	checking, release = make(chan struct{}), make(chan struct{})
	checked, revoked := make(chan error, 1), make(chan error, 1)
	go func() { checked <- busy.Check(ctx, call) }()
	<-checking
	go func() { revoked <- busy.RevalidateTrust(nil) }()
	deadline := time.Now().Add(5 * time.Second)
	for busy.Status().Health == lifecycle.Ready && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	forbidden := busy.Stop(ctx, call)
	close(release)
	if !errors.Is(<-checked, manifest.ErrUntrusted) || !errors.Is(<-revoked, manifest.ErrUntrusted) || !errors.Is(forbidden, rpc.Unavailable) {
		t.Fatal("in-flight revocation did not fence the process", forbidden)
	}
	checking = nil
	if s := busy.Status(); s.Failures != 1 || s.Exhausted || s.Health != lifecycle.Stopped {
		t.Fatal(s)
	}

	// A replacement signed by a new key under the same ID cannot validate
	// the old live image. Emulate an external restore of the whole slot file.
	m := start()
	replacement := t.TempDir()
	must(os.Chmod(replacement, 0700))
	rotated := map[string]manifest.Key{"local": {Public: other}}
	next, err := moduleloader.Open(replacement, "probe", rotated)
	must(err)
	must(next.Install(data, artifact, ed25519.Sign(otherKey, data)))
	must(next.Close())
	must(os.Rename(filepath.Join(replacement, "slots.v1"), filepath.Join(dir, "slots.v1")))
	if err := m.RevalidateTrust(rotated); !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal("revalidated replacement instead of original image", err)
	}
	trust = rotated
	fresh := start()
	must(fresh.Check(ctx, call))
	must(fresh.Stop(ctx, call))
	must(fresh.Close())
}
