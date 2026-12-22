package integration

import (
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

// A bad release must not restart the host or a second profile. Recovery
// requires a fresh trust check on the old slot and an explicit new intent.
func TestIndependentModuleUpdateRollback(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	build := func(version string) []byte {
		t.Helper()
		bin := filepath.Join(t.TempDir(), "probe")
		cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", "-X main.version="+version, "-o", bin, ".")
		cmd.Dir = "../../../modules/probe"
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("probe %v %s", err, out)
		}
		data, err := os.ReadFile(bin)
		must(err)
		return data
	}
	old, release := build("1.0.0"), build("1.1.0")
	first, firstKey, err := ed25519.GenerateKey(nil)
	must(err)
	second, secondKey, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"first": {Public: first}, "second": {Public: second}}
	home, guest := t.TempDir(), t.TempDir()
	must(os.Chmod(home, 0700))
	must(os.Chmod(guest, 0700))
	install := func(dir, version, id string, key ed25519.PrivateKey, artifact []byte) [32]byte {
		t.Helper()
		spec := manifest.NewV1("probe", version, id, artifact, manifest.Limits{CPUMillis: 100, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
		raw, err := spec.Canonical()
		must(err)
		store, err := moduleloader.Open(dir, "probe", trust)
		must(err)
		must(store.Install(raw, artifact, ed25519.Sign(key, raw)))
		must(store.Close())
		return sha256.Sum256(raw)
	}
	firstDigest := install(home, "1.0.0", "first", firstKey, old)
	guestDigest := install(guest, "1.1.0", "second", secondKey, release)
	intent := func(dir, profile string, generation uint64, digest [32]byte, enabled bool) {
		t.Helper()
		must(modulehost.CommitDesired(dir, generation-1, modulehost.Desired{
			Profile: profile, Generation: generation, ManifestSHA256: digest, Enabled: enabled,
		}))
	}
	intent(home, "home", 1, firstDigest, true)
	intent(guest, "guest", 1, guestDigest, true)
	s, err := modulehost.NewTrustSupervisor(1, trust)
	must(err)
	defer s.Close()
	call := lifecycle.Call{ModuleID: "probe", OperationID: "update", CorrelationID: "trial"}
	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Second, MaxBackoff: time.Minute}
	start := func(dir, profile string) (*modulehost.Managed, error) {
		return s.Resume(ctx, dir, profile, policy, func(_ rpc.Method, scope, id string) bool {
			return scope == profile && id == "probe"
		}, call)
	}
	other, err := start(guest, "guest")
	must(err)
	before := other.Status()
	checkGuest := func() {
		t.Helper()
		must(other.Check(ctx, call))
		if got := other.Status(); got != before || got.Version != "1.1.0" || got.Health != lifecycle.Ready {
			t.Fatal("unrelated profile changed", got)
		}
	}
	m, err := start(home, "home")
	must(err)
	must(m.Stop(ctx, call))
	must(m.Close())
	intent(home, "home", 2, firstDigest, false)

	// A validly signed static ELF advertises a different IPC version from
	// the release manifest. Refuse readiness and do not silently fall back.
	bad := install(home, "1.1.1", "second", secondKey, release)
	intent(home, "home", 3, bad, true)
	if next, err := start(home, "home"); next != nil || !errors.Is(err, rpc.Incompatible) {
		t.Fatal("mismatched release started", err)
	}
	st, err := modulehost.LoadDesired(home)
	must(err)
	if st.Running || st.Failures != 1 || !st.Exhausted || st.Desired.ManifestSHA256 != bad {
		t.Fatal("failed trial was not settled", st)
	}
	checkGuest()
	intent(home, "home", 4, bad, false)
	rollback := func() error {
		store, err := moduleloader.Open(home, "probe", trust)
		if err != nil {
			return err
		}
		return errors.Join(store.Rollback(), store.Close())
	}
	trust["first"] = manifest.Key{Public: first, Revoked: true}
	must(s.UpdateTrust(2, trust))
	if err := rollback(); !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal("rolled back to a revoked release", err)
	}
	checkGuest()
	trust["first"] = manifest.Key{Public: first}
	must(s.UpdateTrust(3, trust))
	must(rollback())
	intent(home, "home", 5, firstDigest, true)
	m, err = start(home, "home")
	must(err)
	must(m.Check(ctx, call))
	if got := m.Status(); got.Version != "1.0.0" || got.Generation != 5 || got.Health != lifecycle.Ready || got.Failures != 0 {
		t.Fatal("rollback did not restore original release", got)
	}
	checkGuest()
	// Republish with the correct manifest while the other instance
	// continues using the same signed release from its own directory.
	must(m.Stop(ctx, call))
	must(m.Close())
	intent(home, "home", 6, firstDigest, false)
	fixed := install(home, "1.1.0", "second", secondKey, release)
	intent(home, "home", 7, fixed, true)
	m, err = start(home, "home")
	must(err)
	must(m.Check(ctx, call))
	if got := m.Status(); got.Version != "1.1.0" || got.Generation != 7 || got.Health != lifecycle.Ready {
		t.Fatal("corrected release did not start", got)
	}
	checkGuest()
	for _, handle := range []*modulehost.Managed{m, other} {
		must(handle.Stop(ctx, call))
		must(handle.Close())
	}
}
