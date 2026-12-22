//go:build corepilot

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/runtimehost"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/store"
)

// Interrupt the real owner between the simulator's durable effect and the
// SQLite commit. Only this test helper has a crash injection path.
func TestRuntimeCommand(t *testing.T) {
	const crash = "VPNGUARD_RUNTIME_CRASH"
	if root := os.Getenv(crash); root != "" {
		// Model a previous Linux owner that used the default service umask.
		syscall.Umask(0022)
		p := simulator.Pool{Directory: filepath.Join(root, "simulator")}
		f := faults{Pool: p, apply: func(ctx context.Context, c pilot.Change) error {
			if os.Getenv("VPNGUARD_RUNTIME_PARTIAL") == "1" {
				if err := p.ApplyPartial(ctx, c); !errors.Is(err, pilot.ErrPartial) {
					return err
				}
			} else if err := p.Apply(ctx, c); err != nil {
				return err
			}
			os.Exit(23)
			return nil
		}}
		o, _, _ := startPilot(t, pilot.Options{Directory: filepath.Join(root, "store"), Scope: "home", Baseline: pool(2), Epoch: 1, Queue: 1, Timeout: 5 * time.Second}, f)
		t.Fatal(<-submit(t, o, edit(t, o)))
	}
	binary := filepath.Join(t.TempDir(), "vpnguard-core")
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-mod=readonly", "-tags", "corepilot", "-o", binary, "../../../cmd/vpnguard-core")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	run := func(code int, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = []string{}
		out, err := cmd.Output()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code || len(out) != 0 {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				t.Log(string(exit.Stderr))
			}
			t.Fatalf("%q: %v stdout=%q, expected exit %d", args, err, out, code)
		}
	}
	root := filepath.Join(t.TempDir(), "pilot")
	run(2, "--pilot")
	run(2, "--pilot-set", root, "0", "65537", "40", "one")
	run(1, "--pilot", root)
	run(0, "--pilot-init", root)
	run(1, "--pilot-init", root)
	interrupt := func(partial string) {
		t.Helper()
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRuntimeCommand$")
		child.Env = append(os.Environ(), crash+"="+root, "VPNGUARD_RUNTIME_PARTIAL="+partial)
		out, err := child.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 23 {
			t.Fatalf("crash: %v %s", err, out)
		}
	}
	interrupt("0")

	p := simulator.Pool{Directory: filepath.Join(root, "simulator")}
	before, err := p.Receipt(t.Context())
	if err != nil || before.Sealed || before.Writes != 1 {
		t.Fatal(before, err)
	}
	start := func(revision, generation, writes, undos uint64, sig syscall.Signal) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "--pilot", root)
		cmd.Env = []string{}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmd.ProcessState == nil {
				cancel()
				cmd.Wait()
			}
			if stderr.Len() > 0 {
				t.Errorf("stderr: %s", stderr.String())
			}
		}()
		decode := json.NewDecoder(stdout)
		check := func(state kernel.State) {
			t.Helper()
			var event runtimehost.Event
			want := runtimehost.Event{Schema: "vpnguard.core-pilot.v1", State: state, Revision: revision, Generation: generation}
			if err := decode.Decode(&event); err != nil || event != want {
				t.Fatal(event, err)
			}
		}
		check(kernel.Ready)
		receipt, err := p.Receipt(ctx)
		if err != nil || !receipt.Sealed || receipt.Writes != writes || receipt.Undos != undos || receipt.Partial {
			t.Fatal(receipt, err)
		}
		run(1, "--pilot", root)
		run(1, "--pilot-set", root, "1", "8", "120", "another")
		if err = cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		check(kernel.Stopped)
		if err = decode.Decode(new(any)); !errors.Is(err, io.EOF) {
			t.Fatal("extra output", err)
		}
		if err = cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	start(1, 2, 1, 0, syscall.SIGTERM)
	run(0, "--pilot-set", root, "1", "6", "110", "two")
	run(0, "--pilot-set", root, "1", "6", "110", "two")
	run(1, "--pilot-set", root, "1", "6", "110", "stale")
	run(1, "--pilot-set", root, "2", "7", "110", "two")
	start(2, 3, 2, 0, syscall.SIGINT)
	err = store.WithActive(t.Context(), filepath.Join(root, "store"), func(db *store.Store) error {
		batch, err := db.PolicyBatch(t.Context(), "home", 10)
		if err != nil || len(batch.Events) != 2 || batch.Events[0].ID != before.ID {
			t.Errorf("unexpected outbox %v: %v", batch, err)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Transfer(t.Context(), "other", 2); err != nil {
		t.Fatal(err)
	}
	run(1, "--pilot", root)

	// In a different installation a crash interrupted a two-field edit.
	// The next startup must undo the partial change, exactly once.
	root = filepath.Join(t.TempDir(), "partial")
	p = simulator.Pool{Directory: filepath.Join(root, "simulator")}
	run(0, "--pilot-init", root)
	interrupt("1")
	start(0, 3, 1, 1, syscall.SIGTERM)
	start(0, 3, 1, 1, syscall.SIGINT)
}
