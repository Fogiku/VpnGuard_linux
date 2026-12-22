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

func TestVerifiedProcessRestartAndRollback(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: pub}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	install := func(version string) [32]byte {
		t.Helper()
		bin := filepath.Join(t.TempDir(), "probe")
		build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-ldflags", "-X main.version="+version, "-o", bin, ".")
		build.Dir = "../../../modules/probe"
		build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		artifact, err := os.ReadFile(bin)
		must(err)
		m := manifest.NewV1("probe", version, "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 262144})
		data, err := m.Canonical()
		must(err)
		s, err := moduleloader.Open(dir, "probe", trust)
		must(err)
		defer s.Close()
		must(s.Install(data, artifact, ed25519.Sign(key, data)))
		return sha256.Sum256(data)
	}
	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Millisecond, MaxBackoff: time.Second, MaxRestarts: 2}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "restore", CorrelationID: "session"}
	permit := true
	allow := func(_ rpc.Method, profile, id string) bool { return permit && profile == "home" && id == "probe" }
	first := install("1.0.0")
	desired := modulehost.Desired{Profile: "home", Generation: 1, ManifestSHA256: first}
	resume := func(version string, normal bool) {
		t.Helper()
		i, err := modulehost.Restore(ctx, dir, trust, desired, policy, allow, call)
		must(err)
		defer i.Close()
		st := i.Status()
		if st.Version != version || st.Generation != desired.Generation || st.Enabled != desired.Enabled {
			t.Fatal(st)
		}
		if other, err := moduleloader.Open(dir, "probe", trust); err == nil {
			other.Close()
			t.Fatal("second owner")
		}
		if desired.Enabled {
			if st.Health != lifecycle.Ready {
				t.Fatal(st)
			}
			must(i.Check(ctx, call))
			if normal {
				must(i.Stop(ctx, call))
				if i.Status().Health != lifecycle.Stopped {
					t.Fatal(i.Status())
				}
			}
		} else if st.Health != lifecycle.Stopped {
			t.Fatal(st)
		}
		must(i.Close())
		if i.Status().Health != lifecycle.Stopped || !errors.Is(i.Check(ctx, call), rpc.Unavailable) {
			t.Fatal("closed instance still ready")
		}
	}
	resume("1.0.0", true)
	desired.Enabled = true
	permit = false
	if i, err := modulehost.Restore(ctx, dir, trust, desired, policy, allow, call); i != nil || !errors.Is(err, rpc.Denied) {
		t.Fatalf("denied restart %v", err)
	}
	permit = true
	resume("1.0.0", false)
	resume("1.0.0", true)
	second := install("1.1.0")
	if i, err := modulehost.Restore(ctx, dir, trust, desired, policy, allow, call); i != nil || !errors.Is(err, rpc.Conflict) {
		t.Fatalf("stale intent %v", err)
	}
	desired.Generation, desired.ManifestSHA256 = 2, second
	resume("1.1.0", true)
	s, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	must(s.Rollback())
	must(s.Close())
	desired.Generation, desired.ManifestSHA256 = 3, first
	resume("1.0.0", true)
}
