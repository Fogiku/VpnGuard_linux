package integration

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleloader"
)

func TestSignedTrustRestart(t *testing.T) {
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
	root, authority, err := ed25519.GenerateKey(nil)
	must(err)
	pub, signer, err := ed25519.GenerateKey(nil)
	must(err)
	dir, source, external := t.TempDir(), t.TempDir(), t.TempDir()
	for _, path := range []string{dir, source, external} {
		must(os.Chmod(path, 0700))
	}
	keys := map[string]manifest.Key{"local": {Public: pub}}
	spec := manifest.NewV1("probe", "1.0.0", "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
	data, err := spec.Canonical()
	must(err)
	loader, err := moduleloader.Open(dir, "probe", keys)
	must(err)
	must(loader.Install(data, artifact, ed25519.Sign(signer, data)))
	must(loader.Close())
	must(modulehost.CommitDesired(dir, 0, modulehost.Desired{Profile: "home", Enabled: true, Generation: 1, ManifestSHA256: sha256.Sum256(data)}))

	// Only the fixture publisher has the authority key or may advance
	// the checkpoint. Local package recovery never writes the latter.
	write := func(dir, name string, data []byte) {
		t.Helper()
		path := filepath.Join(dir, name)
		must(os.WriteFile(path+".new", data, 0600))
		must(os.Rename(path+".new", path))
	}
	signed := func(revision uint64, revoked bool) []byte {
		body, err := json.Marshal(modulehost.TrustPolicy{
			Format: modulehost.TrustFormat, Domain: "lab", Revision: revision,
			Keys: map[string]manifest.Key{"local": {Public: pub, Revoked: revoked}},
		})
		must(err)
		return append(ed25519.Sign(authority, body), body...)
	}
	publish := func(revision uint64, revoked bool) {
		policy := signed(revision, revoked)
		anchor, err := json.Marshal(modulehost.TrustAnchor{Revision: revision, SHA256: sha256.Sum256(policy)})
		must(err)
		write(source, "trust.v1", policy)
		write(external, "trust-anchor.v1", anchor)
	}
	open := func() *modulehost.TrustSupervisor {
		t.Helper()
		pin := slices.Clone(root)
		s, err := modulehost.OpenSignedTrust(source, external, "lab", pin)
		must(err)
		pin[0]++
		t.Cleanup(func() { must(s.Close()) })
		return s
	}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "start", CorrelationID: "session"}
	policy := lifecycle.Policy{CallTimeout: 4 * time.Second, InitialBackoff: time.Second, MaxBackoff: time.Minute}
	start := func(s *modulehost.TrustSupervisor) (*modulehost.Managed, error) {
		return s.Resume(ctx, dir, "home", policy, func(_ rpc.Method, profile, id string) bool {
			return profile == "home" && id == "probe"
		}, call)
	}
	stopped := func(m *modulehost.Managed) {
		t.Helper()
		if m.Status().Health != lifecycle.Stopped || !errors.Is(m.Check(ctx, call), rpc.Unavailable) {
			t.Fatal("stale process admitted after loss of trust")
		}
		st, err := modulehost.LoadDesired(dir)
		must(err)
		if st.Running || st.Failures != 0 || st.Exhausted {
			t.Fatal("revocation changed the crash budget", st)
		}
	}

	publish(10, false)
	s := open()
	m, err := start(s)
	must(err)
	must(m.Check(ctx, call))
	publish(11, true)
	must(s.Reload())
	stopped(m)
	must(s.Close())

	// Restore the local file from backup, or substitute a different valid
	// grant with the exact current revision. The external pin did not move.
	for _, revision := range []uint64{10, 11, 12} {
		write(source, "trust.v1", signed(revision, false))
		if next, err := modulehost.OpenSignedTrust(source, external, "lab", root); next != nil || !errors.Is(err, manifest.ErrUntrusted) {
			t.Fatal("accepted unapproved signed grant", revision, err)
		}
	}
	write(source, "trust.v1", signed(11, true))
	s = open()
	if next, err := start(s); next != nil || !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal("restart lost revocation", err)
	}
	publish(12, false)
	m, err = start(s) // Resume must refresh even without explicit notification.
	must(err)
	must(m.Check(ctx, call))

	// Interrupt publication after just one file. No process may continue
	// on the old policy. Neither a stale nor a repaired file revives s.
	write(source, "trust.v1", signed(13, true))
	if next, err := start(s); next != nil || !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal("launch ignored inconsistent checkpoint", err)
	}
	stopped(m)
	publish(13, true)
	if err := s.Reload(); !errors.Is(err, rpc.Unavailable) {
		t.Fatal("stale supervisor reused", err)
	}
	s = open()
	if next, err := start(s); next != nil || !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal("repaired source bypassed revocation", err)
	}
}
