package moduleloader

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
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func build(t *testing.T, version string) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "probe")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", "-X main.version="+version, "-o", path, ".")
	cmd.Dir = "../../../modules/probe"
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("probe: %v %s", err, out)
	}
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}

func sign(t *testing.T, priv ed25519.PrivateKey, version string, binary []byte) ([]byte, []byte) {
	t.Helper()
	m := manifest.NewV1("probe", version, "test", binary, manifest.Limits{MemoryMiB: 64, CPUMillis: 100, FDs: 32, QueueBytes: 4096})
	data, err := m.Canonical()
	must(t, err)
	return data, ed25519.Sign(priv, data)
}

func selected(t *testing.T, s *Store, version string) *Installed {
	t.Helper()
	i, err := s.Current()
	must(t, err)
	t.Cleanup(func() { i.Close() })
	if got := i.Verified().Manifest().Version; got != version {
		t.Fatalf("selected %s, expected %s", got, version)
	}
	return i
}

func run(t *testing.T, i *Installed, version string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd, err := i.Command(ctx)
	must(t, err)
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "probe "+version+" sdk=1 generation=23 stopped\n" {
		t.Fatalf("run probe: %v %q", err, out)
	}
}

func TestSignedRestartRollbackAndPinnedExecution(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	pub, priv, err := ed25519.GenerateKey(nil)
	must(t, err)
	trust := map[string]manifest.Key{"test": {Public: pub}}
	open := func() *Store {
		s, err := Open(dir, "probe", trust)
		must(t, err)
		t.Cleanup(func() { s.Close() })
		return s
	}
	s := open()
	if _, err := Open(dir, "probe", trust); err == nil {
		t.Fatal("second writer")
	}
	if _, err := s.Current(); !errors.Is(err, ErrEmpty) {
		t.Fatal(err)
	}

	script := []byte("#!/bin/sh\nexit 0\n")
	d, sig := sign(t, priv, "1.0.0", script)
	if err := s.Install(d, script, sig); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	first := build(t, "1.0.0")
	d, sig = sign(t, priv, "1.0.0", first)
	must(t, s.Install(d, first, sig))
	if err := s.Install(d, first, sig); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := s.Rollback(); !errors.Is(err, ErrEmpty) {
		t.Fatal(err)
	}
	// Callers cannot mutate an installed package or its captured trust.
	first[0] ^= 1
	sig[0] ^= 1
	delete(trust, "test")
	run(t, selected(t, s, "1.0.0"), "1.0.0")
	trust["test"] = manifest.Key{Public: pub}

	second := build(t, "1.1.0")
	d, sig = sign(t, priv, "1.1.0", second)
	if err := s.Install(d, first, sig); !errors.Is(err, manifest.ErrIntegrity) {
		t.Fatal(err)
	}
	sig[0] ^= 1
	if err := s.Install(d, second, sig); !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal(err)
	}
	selected(t, s, "1.0.0")
	sig[0] ^= 1
	must(t, s.Install(d, second, sig))
	must(t, s.Close())
	if _, err := s.Current(); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	revoked := map[string]manifest.Key{"test": {Public: pub, Revoked: true}}
	if _, err := Open(dir, "probe", revoked); !errors.Is(err, manifest.ErrUntrusted) {
		t.Fatal(err)
	}
	if _, err := Open(dir, "other", trust); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	s = open()
	pinned := selected(t, s, "1.1.0")
	if _, err := pinned.file.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("writable executable")
	}
	must(t, s.Rollback())
	must(t, s.Close())
	s = open()
	run(t, selected(t, s, "1.0.0"), "1.0.0")
	// The old handle still denotes its measured bytes after an atomic switch.
	run(t, pinned, "1.1.0")
	must(t, pinned.Close())
	if _, err := pinned.Command(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}

	path := filepath.Join(dir, slotFile)
	raw, err := os.ReadFile(path)
	must(t, err)
	must(t, os.Chmod(path, 0600))
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	if err := s.Rollback(); !errors.Is(err, manifest.ErrIntegrity) {
		t.Fatal(err)
	}
	selected(t, s, "1.0.0")
	raw[header+1024] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	if _, err := s.Current(); !errors.Is(err, manifest.ErrIntegrity) {
		t.Fatal(err)
	}
	must(t, s.Close())
	if _, err := Open(dir, "probe", trust); !errors.Is(err, manifest.ErrIntegrity) {
		t.Fatal(err)
	}
}

func TestRejectUnsafeStorage(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0755))
	if _, err := Open(dir, "probe", nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	must(t, os.Chmod(dir, 0700))
	path := filepath.Join(dir, slotFile)
	must(t, os.WriteFile(path, []byte("short"), 0600))
	if _, err := Open(dir, "probe", nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	must(t, os.Rename(path, path+".old"))
	must(t, os.Symlink(path+".old", path))
	if _, err := Open(dir, "probe", nil); err == nil || errors.Is(err, ErrInvalid) {
		t.Fatal("followed symlink", err)
	}
}
