package lifecycle

import (
	"context"
	"crypto/ed25519"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

func verified(t *testing.T, id, version string, dependencies ...string) manifest.Verified {
	t.Helper()
	payload := []byte(id + version)
	spec := manifest.NewV1(id, version, "test", payload, manifest.Limits{
		MemoryMiB: 32, CPUMillis: 100, FDs: 16, QueueBytes: 1024,
	})
	spec.Dependencies = append(spec.Dependencies, dependencies...)
	data, err := spec.Canonical()
	must(t, err)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	v, err := manifest.Verify(data, payload, ed25519.Sign(key, data),
		map[string]manifest.Key{"test": {Public: key.Public().(ed25519.PublicKey)}})
	must(t, err)
	return v
}

type module struct {
	start             func(rpc.Request) (rpc.Ready, error)
	checkErr, stopErr error
}

func (f *module) Start(_ context.Context, r rpc.Request) (rpc.Ready, error) {
	if f.start != nil {
		return f.start(r)
	}
	return rpc.Ready{Generation: r.Generation}, nil
}

func (f *module) Health(_ context.Context, r rpc.Request) (rpc.Ready, error) {
	return rpc.Ready{Generation: r.Generation}, f.checkErr
}

func (f *module) Stop(context.Context, rpc.Request) error { return f.stopErr }

func registry(t *testing.T) *Manager {
	t.Helper()
	m, err := New("home", Policy{CallTimeout: time.Second, InitialBackoff: time.Second,
		MaxBackoff: 3 * time.Second, MaxRestarts: 3}, func(rpc.Method, string, string) bool { return true })
	must(t, err)
	return m
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func status(t *testing.T, m *Manager, id string, health Health) Status {
	t.Helper()
	s, ok := m.Status(id)
	if !ok || s.Health != health {
		t.Fatalf("%s: got %+v, want %s", id, s, health)
	}
	return s
}

func call(id string) Call {
	return Call{ModuleID: id, OperationID: "op-1", CorrelationID: "trace-1"}
}

func TestLifecycleAndIndependentUpdate(t *testing.T) {
	m := registry(t)
	ctx := t.Context()
	const id = "probe"
	c := call(id)
	handler := &module{}
	v1 := verified(t, id, "1.0.0")
	v2 := verified(t, id, "1.1.0")
	if len(m.Order()) != 0 || m.Install(manifest.Verified{}, handler) == nil {
		t.Fatal("invalid initial registry")
	}
	must(t, m.Install(v1, handler))
	if s := status(t, m, id, Stopped); s.Enabled || s.Generation != 0 || m.Enable(id) == nil || m.Install(v1, handler) == nil {
		t.Fatal(s)
	}
	must(t, m.Configure(id, 7))
	if m.Configure(id, 6) == nil || m.Start(ctx, c) == nil {
		t.Fatal("stale config or disabled start accepted")
	}
	must(t, m.Enable(id))
	must(t, m.Start(ctx, c))
	must(t, m.Check(ctx, c))
	if m.Disable(id) == nil || m.Uninstall(id) == nil || m.Update(id, v2, handler) == nil || m.Configure(id, 8) == nil {
		t.Fatal("changed running instance")
	}
	status(t, m, id, Ready)
	must(t, m.Stop(ctx, c))
	if !status(t, m, id, Stopped).Enabled || m.Update(id, v2, handler) == nil {
		t.Fatal("stop changed intent")
	}
	must(t, m.Disable(id))
	if m.Update(id, verified(t, "other", "1.1.0"), handler) == nil || m.Update(id, v1, handler) == nil {
		t.Fatal("wrong identity or duplicate version")
	}
	stale := &module{start: func(rpc.Request) (rpc.Ready, error) {
		return rpc.Ready{Generation: 6}, nil
	}}
	must(t, m.Update(id, v2, stale))
	if s := status(t, m, id, Stopped); s.Version != "1.1.0" || s.Enabled || s.Generation != 7 {
		t.Fatal(s)
	}
	must(t, m.Enable(id))
	if m.Start(ctx, c) != rpc.Conflict || m.Rollback(id) == nil {
		t.Fatal("accepted stale readiness or live rollback")
	}
	status(t, m, id, Degraded)
	stale.stopErr = rpc.Unavailable
	if m.Stop(ctx, c) != rpc.Unavailable || m.Disable(id) == nil {
		t.Fatal("unconfirmed stop")
	}
	stale.stopErr = nil
	must(t, m.Stop(ctx, c))
	must(t, m.Disable(id))
	must(t, m.Rollback(id))
	if m.Rollback(id) == nil || status(t, m, id, Stopped).Version != "1.0.0" {
		t.Fatal("unexpected rollback slot")
	}
	must(t, m.Enable(id))
	must(t, m.Start(ctx, c))
	must(t, m.Stop(ctx, c))
	must(t, m.Disable(id))
	must(t, m.Uninstall(id))
	if _, present := m.Status(id); present || len(m.Order()) != 0 {
		t.Fatal("still installed")
	}
}

func TestDependenciesAndLossOfHealth(t *testing.T) {
	ctx := t.Context()
	m := registry(t)
	base := &module{checkErr: rpc.Unavailable}
	must(t, m.Install(verified(t, "base", "1.0.0"), base))
	must(t, m.Install(verified(t, "middle", "1.0.0", "base"), &module{}))
	must(t, m.Install(verified(t, "leaf", "1.0.0", "middle"), &module{}))
	if m.Uninstall("base") == nil || m.Update("base", verified(t, "base", "2.0.0", "leaf"), &module{}) == nil {
		t.Fatal("permitted dangling dependency or cycle")
	}
	order := m.Order()
	if !slices.Equal(order, []string{"base", "middle", "leaf"}) || status(t, m, "base", Stopped).Version != "1.0.0" {
		t.Fatal(order)
	}
	for _, id := range order {
		must(t, m.Configure(id, 1))
		must(t, m.Enable(id))
	}
	if m.Start(ctx, call("leaf")) != rpc.Unavailable {
		t.Fatal("started without dependencies")
	}
	for _, id := range order {
		must(t, m.Start(ctx, call(id)))
	}
	if m.Check(ctx, call("base")) != rpc.Unavailable || m.Stop(ctx, call("base")) != rpc.Conflict {
		t.Fatal("ignored loss of health or stopped under live consumer")
	}
	slices.Reverse(order)
	for _, id := range order {
		status(t, m, id, Degraded)
		must(t, m.Stop(ctx, call(id)))
		must(t, m.Disable(id))
		must(t, m.Uninstall(id))
	}
}

func TestCrashLoopBackoffAndBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		m := registry(t)
		c := call("probe")
		h := &module{checkErr: rpc.Unavailable, start: func(rpc.Request) (rpc.Ready, error) {
			panic("module crashed")
		}}
		must(t, m.Install(verified(t, c.ModuleID, "1.0.0"), h))
		must(t, m.Configure(c.ModuleID, 1))
		must(t, m.Enable(c.ModuleID))
		if err := m.Start(ctx, c); err != rpc.Unavailable {
			t.Fatal(err)
		}
		h.start = nil
		for i, seconds := range []int{1, 2, 3} {
			must(t, m.Stop(ctx, c))
			s := status(t, m, c.ModuleID, Stopped)
			delay := time.Duration(seconds) * time.Second
			if s.Failures != uint16(i+1) || time.Until(s.RetryAfter) != delay {
				t.Fatal(s)
			}
			time.Sleep(delay - time.Nanosecond)
			if m.Start(ctx, c) != rpc.Unavailable {
				t.Fatal("premature restart")
			}
			time.Sleep(time.Nanosecond)
			must(t, m.Start(ctx, c))
			if m.Check(ctx, c) != rpc.Unavailable {
				t.Fatal("ignored crash")
			}
		}
		must(t, m.Stop(ctx, c))
		time.Sleep(time.Hour)
		if !status(t, m, c.ModuleID, Stopped).Exhausted || m.Start(ctx, c) != rpc.Unavailable || m.Enable(c.ModuleID) == nil {
			t.Fatal("restart budget bypass")
		}
		must(t, m.Disable(c.ModuleID))
		must(t, m.Enable(c.ModuleID))
		must(t, m.Start(ctx, c))
	})
}

func TestTimedOutStartRequiresConfirmedStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		m := registry(t)
		c := call("probe")
		release := make(chan struct{})
		h := &module{start: func(r rpc.Request) (rpc.Ready, error) {
			<-release
			return rpc.Ready{Generation: r.Generation}, nil
		}}
		must(t, m.Install(verified(t, c.ModuleID, "1.0.0"), h))
		must(t, m.Configure(c.ModuleID, 1))
		must(t, m.Enable(c.ModuleID))
		done := make(chan error, 1)
		go func() { done <- m.Start(ctx, c) }()
		synctest.Wait()
		status(t, m, c.ModuleID, Starting)
		if m.Start(ctx, c) != rpc.Conflict || m.Stop(ctx, c) != rpc.Conflict {
			t.Fatal("allowed concurrent transitions")
		}
		if err := <-done; err != rpc.Timeout {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if m.Stop(ctx, c) != rpc.Conflict || m.Start(ctx, c) != rpc.Conflict {
			t.Fatal("timed-out start still owns the slot")
		}
		close(release)
		synctest.Wait()
		status(t, m, c.ModuleID, Degraded)
		must(t, m.Stop(ctx, c))
		must(t, m.Start(ctx, c))
	})
}

func TestDeniedBeforeAndAfterDispatch(t *testing.T) {
	access := false
	m, err := New("home", Policy{CallTimeout: time.Second, InitialBackoff: time.Second, MaxBackoff: time.Second},
		func(rpc.Method, string, string) bool { return access })
	must(t, err)
	ctx := t.Context()
	c := call("probe")
	starts := 0
	h := &module{start: func(rpc.Request) (rpc.Ready, error) {
		starts++
		return rpc.Ready{}, rpc.Denied
	}}
	if m.Start(ctx, c) != rpc.Denied {
		t.Fatal("leaked missing module")
	}
	must(t, m.Install(verified(t, c.ModuleID, "1.0.0"), h))
	must(t, m.Configure(c.ModuleID, 1))
	must(t, m.Enable(c.ModuleID))
	if m.Start(ctx, c) != rpc.Denied || starts != 0 {
		t.Fatal("called without rights")
	}
	access = true
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if m.Start(canceled, c) != rpc.Canceled || starts != 0 {
		t.Fatal("called with canceled context")
	}
	if status(t, m, c.ModuleID, Stopped).Failures != 0 {
		t.Fatal("charged a rejected request")
	}
	if m.Start(ctx, c) != rpc.Denied || starts != 1 || m.Disable(c.ModuleID) == nil {
		t.Fatal("discarded partially started module")
	}
	status(t, m, c.ModuleID, Degraded)
	must(t, m.Stop(ctx, c))
	must(t, m.Disable(c.ModuleID))
}
