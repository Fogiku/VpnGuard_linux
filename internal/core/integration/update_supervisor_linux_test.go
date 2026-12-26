package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/update"
	"vpnguard/internal/core/updatesupervisor"
)

func buildUpdateProgram(t *testing.T, path string, flags ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	dst := filepath.Join(t.TempDir(), "program")
	args := []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", dst}
	args = append(args, flags...)
	cmd := exec.CommandContext(ctx, "go", append(args, path)...)
	cmd.Dir = "../../.."
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return dst
}

func (u updates) program(t *testing.T, version uint64, path string) update.Bundle {
	t.Helper()
	b := u.release(version)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b.Core = data
	b.Manifest.Core = sha256.Sum256(data)
	b.Manifest.Bytes = int64(len(data))
	b.Signature = ed25519.Sign(u.key, b.Manifest.SigningBytes())
	return b
}

func prepareTrial(t *testing.T, u updates, b update.Bundle) (string, string) {
	t.Helper()
	dir := updateDir(t)
	policy := filepath.Join(updateDir(t), "policy")
	marshal := func(v any) []byte {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if err := os.WriteFile(policy, marshal(u.Installer), 0600); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"manifest.json": marshal(b.Manifest), "signature": b.Signature, "core": b.Core, "sbom": b.SBOM, "provenance": b.Provenance} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return policy, dir
}

func TestIndependentUpdateSupervisor(t *testing.T) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("isolated Core requires an unprivileged user")
	}
	updater := buildUpdateProgram(t, "./cmd/vpnguard-updater")
	core := buildUpdateProgram(t, "./cmd/vpnguard-core", "-tags", "corepilot")
	fixture := func(failure string) string {
		return buildUpdateProgram(t, "./internal/core/updatesupervisor/testdata/broken", "-ldflags", "-X main.failure="+failure)
	}
	ctx := t.Context()
	trial := func(t *testing.T, u updates, args ...string) update.Slot {
		t.Helper()
		child, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(child, updater, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("updater: %v: %s", err, out)
		}
		var got update.Slot
		if err = json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		again, err := u.Recover(t.Context())
		if err != nil || got != again {
			t.Fatal(got, again, err)
		}
		return got
	}
	t.Run("signed candidate", func(t *testing.T) {
		u := updateFixture(t)
		old := u.install(t)
		s := u.db(t, old)
		batch, err := s.PolicyBatch(ctx, "audit-0", 1)
		if err != nil || len(batch.Events) != 1 {
			t.Fatal(batch, err)
		}
		if err = errors.Join(s.Acknowledge(ctx, batch.Events[0]), s.Close()); err != nil {
			t.Fatal(err)
		}
		b := u.program(t, 2, core)
		policy, dir := prepareTrial(t, u, b)
		got := trial(t, u, "apply", policy, dir)
		if got.Manifest != b.Manifest || got.Highest != 2 {
			t.Fatal(got)
		}
		s = u.db(t, got)
		batch, err = s.PolicyBatch(ctx, "audit-0", 1)
		if err != nil || batch.Cursor != 1 || len(batch.Events) != 0 {
			t.Fatal(batch, err)
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		if left, err := filepath.Glob(filepath.Join(u.Directory, ".copy-*")); err != nil || len(left) != 0 {
			t.Fatal(left, err)
		}
		if left, err := filepath.Glob(filepath.Join(u.Directory, ".pilot-*")); err != nil || len(left) != 0 {
			t.Fatal(left, err)
		}
		if _, err := u.TrialCore(t.Context(), got); !errors.Is(err, update.ErrRecovery) {
			t.Fatal(err)
		}
		if _, err := updatesupervisor.Apply(t.Context(), u.Installer, b, time.Second); !errors.Is(err, update.ErrRelease) {
			t.Fatal("accepted replay", err)
		}
	})
	t.Run("damaged inputs", func(t *testing.T) {
		u := updateFixture(t)
		b := u.release(2)
		policy, dir := prepareTrial(t, u, b)
		if err := os.Chmod(policy, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := update.LoadInstaller(policy); err == nil {
			t.Fatal("public trust policy")
		}
		if err := os.WriteFile(filepath.Join(dir, "core"), []byte("altered"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := u.Trust.LoadRelease(dir); !errors.Is(err, update.ErrRelease) {
			t.Fatal(err)
		}
	})
	t.Run("damaged after staging", func(t *testing.T) {
		u := updateFixture(t)
		old := u.install(t)
		got, err := u.Apply(t.Context(), u.release(2), time.Minute, func(ctx context.Context, s update.Slot) error {
			if err := os.WriteFile(filepath.Join(s.Directory, "core"), []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := u.TrialCore(ctx, s)
			return err
		})
		if !errors.Is(err, update.ErrRolledBack) || !errors.Is(err, update.ErrRelease) || got.Manifest != old.Manifest {
			t.Fatal(got, err)
		}
	})
	hung := fixture("timeout")
	for _, failure := range []string{"silent", "wrong", "timeout", "crash", "bad-copy", "not-elf"} {
		t.Run(failure, func(t *testing.T) {
			u := updateFixture(t)
			old := u.install(t)
			limit := 10 * time.Second
			b := u.release(2)
			reason := updatesupervisor.ErrHealth
			switch failure {
			case "timeout":
				b = u.program(t, 2, hung)
				limit = time.Second
				reason = context.DeadlineExceeded
			case "bad-copy":
				reason = updatesupervisor.ErrData
				b = u.program(t, 2, fixture(failure))
			case "not-elf":
				reason = update.ErrRelease
			default:
				b = u.program(t, 2, fixture(failure))
			}
			got, err := updatesupervisor.Apply(t.Context(), u.Installer, b, limit)
			if !errors.Is(err, update.ErrRolledBack) || !errors.Is(err, reason) || got.Manifest != old.Manifest || got.Highest != 2 {
				t.Fatal(got, err)
			}
			if again, err := u.Recover(t.Context()); err != nil || again != got {
				t.Fatal(again, err)
			}
		})
	}
	t.Run("updater interrupted during trial", func(t *testing.T) {
		u := updateFixture(t)
		previous := u.program(t, 1, core)
		u.pin.ManifestHash = sha256.Sum256(previous.Manifest.SigningBytes())
		old, err := u.Restore(t.Context(), previous, u.pin)
		if err != nil {
			t.Fatal(err)
		}
		policy, dir := prepareTrial(t, u, u.program(t, 2, hung))
		child, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(child, updater, "apply", policy, dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case err := <-done:
				t.Fatal("updater left before fault injection", err)
			case <-ticker.C:
				files, err := filepath.Glob(filepath.Join(u.Directory, ".pilot-*", "waiting"))
				if err != nil {
					t.Fatal(err)
				}
				if len(files) == 0 {
					continue
				}
				if err := cmd.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err == nil {
					t.Fatal("updater succeeded after kill")
				}
			}
			break
		}
		if _, err := updatesupervisor.Apply(t.Context(), u.Installer, u.release(3), time.Second); !errors.Is(err, update.ErrRecovery) {
			t.Fatal(err)
		}
		refused := errors.New("fail closed")
		if _, err := u.RecoverChecked(t.Context(), func(ctx context.Context, s update.Slot, image []byte) error {
			if s.Manifest != old.Manifest || sha256.Sum256(image) != old.Manifest.Core {
				t.Fatal("candidate leaked into recovery")
			}
			return refused
		}); !errors.Is(err, refused) {
			t.Fatal(err)
		}
		if _, err := updatesupervisor.Apply(t.Context(), u.Installer, u.release(3), time.Second); !errors.Is(err, update.ErrRecovery) {
			t.Fatal("lost trial", err)
		}
		got := trial(t, u, "recover", policy)
		if got.Manifest != old.Manifest || got.Highest != 2 {
			t.Fatal(got)
		}
		if again := trial(t, u, "recover", policy); again != got {
			t.Fatal(again)
		}
	})
}
