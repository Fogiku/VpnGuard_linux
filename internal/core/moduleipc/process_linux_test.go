package moduleipc

import (
	"context"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/moduleloader"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func probe(t *testing.T, permissions ...string) *Process {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "probe")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", binary, ".")
	cmd.Dir = "../../../modules/probe"
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building probe: %v %s", err, out)
	}
	return signedProbe(t, binary, "1.0.0", permissions...)
}

func signedProbe(t *testing.T, binary, version string, permissions ...string) *Process {
	t.Helper()
	artifact, err := os.ReadFile(binary)
	must(t, err)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	public, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	m := manifest.NewV1("probe", version, "test", artifact, manifest.Limits{
		MemoryMiB: 64, CPUMillis: 100, FDs: 32, QueueBytes: 4096,
	})
	m.Permissions = append(m.Permissions, permissions...)
	data, err := m.Canonical()
	must(t, err)
	store, err := moduleloader.Open(dir, "probe", map[string]manifest.Key{"test": {Public: public}})
	must(t, err)
	t.Cleanup(func() { store.Close() })
	must(t, store.Install(data, artifact, ed25519.Sign(key, data)))
	installed, err := store.Current()
	must(t, err)
	t.Cleanup(func() { installed.Close() })
	p, err := New(installed, 5*time.Second)
	must(t, err)
	t.Cleanup(func() { p.Close() })
	return p
}

func request() rpc.Request {
	return rpc.Request{APIVersion: 1, ModuleID: "probe", ProfileID: "home", Generation: 2, OperationID: "op", CorrelationID: "trace"}
}

func TestProbePipes(t *testing.T) {
	p := probe(t)
	ctx := t.Context()
	r := request()
	wrong := r
	wrong.ModuleID = "other"
	if _, err := p.Start(ctx, wrong); err != rpc.Denied || p.child != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		r.Generation++
		start, cancel := context.WithCancel(ctx)
		ready, err := p.Start(start, r)
		cancel()
		must(t, err)
		if ready.Generation != r.Generation {
			t.Fatal(ready)
		}
		child := p.child
		wrong = r
		wrong.ProfileID = "other"
		if _, err := p.Health(ctx, wrong); err != rpc.Denied {
			t.Fatal(err)
		}
		wrong = r
		wrong.Generation++
		if _, err := p.Health(ctx, wrong); err != rpc.Conflict {
			t.Fatal(err)
		}
		if got, err := p.Health(ctx, r); err != nil || got != ready {
			t.Fatal(got, err)
		}
		if i == 1 {
			must(t, child.cmd.Process.Kill())
			<-child.exited
			if _, err := p.Health(ctx, r); err != rpc.Unavailable {
				t.Fatal(err)
			}
		}
		must(t, p.Stop(ctx, r))
		if p.child != nil || child.cmd.ProcessState.Success() != (i != 1) {
			t.Fatal("wrong process exit")
		}
	}
	must(t, p.Close())
	if _, err := p.Start(ctx, r); err != rpc.Unavailable {
		t.Fatal(err)
	}
}

// A child that either ignores the RPC or acknowledges Stop without exiting.
func TestStalledHelper(t *testing.T) {
	if os.Getenv("VPNGUARD_IPC_HELPER") != "stall" {
		return
	}
	call, err := rpc.ReadFrame[rpc.Invocation](os.Stdin)
	must(t, err)
	if call.Method == rpc.Stop {
		must(t, rpc.WriteFrame(os.Stdout, rpc.Receipt{Call: call, Version: "1.0.0"}))
	}
	time.Sleep(time.Minute)
}

func TestBlockedReadAndShutdown(t *testing.T) {
	exe, err := os.Executable()
	must(t, err)
	for _, method := range []rpc.Method{rpc.Health, rpc.Stop} {
		cmd := exec.Command(exe, "-test.run=^TestStalledHelper$")
		cmd.Env = []string{"VPNGUARD_IPC_HELPER=stall"}
		child, err := launch(cmd)
		must(t, err)
		p := &Process{version: "1.0.0", timeout: 200 * time.Millisecond, child: child}
		_, err = p.call(t.Context(), method, request())
		if err != rpc.Timeout || p.child != nil || child.cmd.ProcessState.Success() {
			t.Fatal(method, err)
		}
	}
}
