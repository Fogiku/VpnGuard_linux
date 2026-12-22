// These tests exercise only the independent stage 04 boundary. No Core
// storage, service supervisor or legacy agent is required by the SDK.
package moduletest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	v1 "vpnguard/sdk/v1"
)

func TestVerifiedSDKSession(t *testing.T) {
	const id = "probe"
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]manifest.Key{"local": {Public: pub}}
	verify := func(version string) manifest.Verified {
		artifact := []byte("test module " + version)
		m := manifest.NewV1(id, version, "local", artifact, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 262144})
		data, err := m.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		v, err := manifest.Verify(data, artifact, ed25519.Sign(priv, data), trust)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	ctx := t.Context()
	auth := func(method rpc.Method, profile, module string) bool { return profile == "home" && module == id }
	policy := lifecycle.Policy{CallTimeout: time.Second, InitialBackoff: time.Millisecond, MaxBackoff: time.Second, MaxRestarts: 2}
	manager, err := lifecycle.New("home", policy, auth)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	first, second := v1.NewSession(id), v1.NewSession(id)
	must(manager.Install(verify("1.0.0"), first))
	call := lifecycle.Call{ModuleID: id, OperationID: "operation1", CorrelationID: "session1"}
	cycle := func(version string, generation uint64, session *v1.Session) {
		t.Helper()
		must(manager.Configure(id, generation))
		must(manager.Enable(id))
		must(manager.Start(ctx, call))
		must(manager.Check(ctx, call))
		status, present := manager.Status(id)
		if !present || !status.Enabled || status.Version != version || status.Health != lifecycle.Ready || status.Generation != generation {
			t.Fatal(status)
		}
		req := rpc.Request{APIVersion: 1, ModuleID: id, ProfileID: "home", Generation: generation, OperationID: call.OperationID, CorrelationID: call.CorrelationID}
		ready, err := session.Health(ctx, req)
		if err != nil || ready.Generation != generation {
			t.Fatal(ready, err)
		}
		foreign := req
		foreign.ProfileID = "office"
		if _, err = session.Health(ctx, foreign); !errors.Is(err, rpc.Denied) {
			t.Fatalf("profile mismatch: %v", err)
		}
		must(manager.Stop(ctx, call))
		must(manager.Disable(id))
		if _, err = session.Health(context.Background(), req); !errors.Is(err, rpc.Unavailable) {
			t.Fatalf("still running: %v", err)
		}
	}
	cycle("1.0.0", 1, first)
	must(manager.Update(id, verify("1.1.0"), second))
	cycle("1.1.0", 2, second)
	must(manager.Rollback(id))
	cycle("1.0.0", 3, first)
	must(manager.Uninstall(id))
	if _, present := manager.Status(id); present {
		t.Fatal("uninstalled module still listed")
	}
}
