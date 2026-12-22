package moduletest

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/moduleipc"
	"vpnguard/internal/core/moduleloader"
	v1 "vpnguard/sdk/v1"
)

// The binary implements v1. The signed offers exercise only the common
// version. A v2-only candidate must never replace or start as this probe.
func TestAdjacentOffersKeepWorkingProbe(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "probe")
	cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", bin, ".")
	cmd.Dir = "../../../modules/probe"
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v %s", err, out)
	}
	binary, err := os.ReadFile(bin)
	must(err)
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: pub}}
	store, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	defer store.Close()

	install := func(version string, api, sdk []uint64) error {
		m := manifest.NewV1("probe", version, "local", binary, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 262144})
		m.APIVersions, m.SDKVersions = api, sdk
		data, err := m.Canonical()
		must(err)
		return store.Install(data, binary, ed25519.Sign(key, data))
	}
	must(install("1.0.0", []uint64{1, 2}, []uint64{2, 1}))
	for _, candidate := range []struct{ api, sdk []uint64 }{
		{[]uint64{2}, []uint64{1, 2}},
		{[]uint64{1, 2}, []uint64{2}},
		{[]uint64{2}, []uint64{2}},
	} {
		if err := install("2.0.0", candidate.api, candidate.sdk); !errors.Is(err, manifest.ErrIncompatible) {
			t.Fatal(candidate, err)
		}
	}
	unit, err := store.Current()
	must(err)
	defer unit.Close()
	v := unit.Verified()
	if v.Manifest().Version != "1.0.0" || v.Protocol() != (manifest.Protocol{API: 1, SDK: v1.Version}) {
		t.Fatal(v)
	}
	process, err := moduleipc.New(unit, 5*time.Second)
	must(err)
	defer process.Close()
	r := rpc.Request{
		APIVersion: v.Protocol().API, ModuleID: "probe", ProfileID: "home", Generation: 23,
		OperationID: "start", CorrelationID: "compat",
	}
	ready, err := process.Start(ctx, r)
	must(err)
	wrong := r
	wrong.APIVersion = 2
	if _, err := process.Health(ctx, wrong); err != rpc.Incompatible {
		t.Fatal(err)
	}
	r.OperationID = "health"
	health, err := process.Health(ctx, r)
	must(err)
	if ready.Generation != r.Generation || health != ready {
		t.Fatal(ready, health)
	}
	r.OperationID = "stop"
	must(process.Stop(ctx, r))
}
