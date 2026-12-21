package moduletest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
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

// Terminate a separate owner after IPC Stop but before Close can release
// the durable attempt. A later owner must account for it exactly once.
func TestCrashBeforeAttemptSettlement(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Minute, MaxBackoff: time.Minute, MaxRestarts: 1}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "start", CorrelationID: "crash"}
	allow := func(_ rpc.Method, p, id string) bool { return p == "home" && id == "probe" }
	if dir := os.Getenv("VPNGUARD_TEST_UNSETTLED_SLOT"); dir != "" {
		pub, err := hex.DecodeString(os.Getenv("VPNGUARD_TEST_SLOT_PUBLIC"))
		must(err)
		managed, err := modulehost.Resume(t.Context(), dir, map[string]manifest.Key{"local": {Public: pub}}, "home", policy, allow, call)
		must(err)
		must(managed.Stop(t.Context(), call))
		os.Exit(73)
	}
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", bin, ".")
	build.Dir = "../../../modules/probe"
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	artifact, err := os.ReadFile(bin)
	must(err)
	public, private, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: public}}
	store, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	m := manifest.NewV1("probe", "1.0.0", "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
	data, err := m.Canonical()
	must(err)
	must(store.Install(data, artifact, ed25519.Sign(private, data)))
	must(store.Close())
	want := modulehost.Desired{Profile: "home", Enabled: true, ManifestSHA256: sha256.Sum256(data), Generation: 1}
	must(modulehost.CommitDesired(dir, 0, want))
	self, err := os.Executable()
	must(err)
	cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestCrashBeforeAttemptSettlement$")
	cmd.Env = []string{"VPNGUARD_TEST_UNSETTLED_SLOT=" + dir, "VPNGUARD_TEST_SLOT_PUBLIC=" + hex.EncodeToString(public)}
	var exit *exec.ExitError
	if out, err := cmd.CombinedOutput(); !errors.As(err, &exit) || exit.ExitCode() != 73 {
		t.Fatalf("crash fixture: %v %s", err, out)
	}
	s, err := modulehost.LoadDesired(dir)
	must(err)
	if !s.Running || s.Desired != want {
		t.Fatal(s)
	}
	for range 2 {
		if _, err = modulehost.Resume(t.Context(), dir, trust, "home", policy, allow, call); !errors.Is(err, modulehost.ErrBackoff) {
			t.Fatal(err)
		}
		s, err = modulehost.LoadDesired(dir)
		must(err)
		if s.Running || s.Failures != 1 || s.RetryAfter.IsZero() {
			t.Fatal(s)
		}
	}
}
