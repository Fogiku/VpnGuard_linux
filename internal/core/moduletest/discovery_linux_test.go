package moduletest

import (
	"context"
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
)

func groupProgram(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", bin, ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("probe build: %v %s", err, out)
	}
	return bin
}

func TestInstalledGroup(t *testing.T) {
	bin := groupProgram(t, "../../../modules/probe")
	broken := groupProgram(t, "testdata/unhealthy")
	slot := func(t *testing.T, id, path string, deps ...string) modulehost.Registration {
		c := serviceFixture(t, path, "1.0.0")
		c.Policy.InitialBackoff = 10 * time.Millisecond
		c.Policy.MaxRestarts = 1
		return modulehost.Registration{ID: id, Requires: deps, Config: c}
	}
	load := func(t *testing.T, r modulehost.Registration) modulehost.State {
		t.Helper()
		st, err := modulehost.LoadDesired(r.Config.Directory)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	change := func(t *testing.T, r modulehost.Registration, enabled bool) {
		t.Helper()
		d := load(t, r).Desired
		d.Enabled = enabled
		d.Generation++
		if err := modulehost.CommitDesired(r.Config.Directory, d.Generation-1, d); err != nil {
			t.Fatal(err)
		}
	}
	discover := func(t *testing.T, rs ...modulehost.Registration) *modulehost.Group {
		t.Helper()
		g, err := modulehost.DiscoverPilot(t.Context(), "home", rs)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := g.Close(); err != nil {
				t.Error(err)
			}
		})
		return g
	}
	t.Run("reject before first launch", func(t *testing.T) {
		a, b := slot(t, "a", bin), slot(t, "b", bin, "a")
		if _, err := modulehost.Discover(t.Context(), "home", []modulehost.Registration{a}); !errors.Is(err, rpc.Denied) {
			t.Fatal("missing isolation", err)
		}
		invalid := func(want error, entries ...modulehost.Registration) {
			t.Helper()
			if g, err := modulehost.DiscoverPilot(t.Context(), "home", entries); g != nil || !errors.Is(err, want) {
				t.Fatal("accepted invalid discovery", g, err)
			}
		}
		invalid(rpc.Validation, make([]modulehost.Registration, modulehost.MaxRegistrations+1)...)
		invalid(manifest.ErrDependency, b)
		invalid(manifest.ErrDependency, a, a)
		bad := a
		bad.Requires = []string{"b"}
		invalid(manifest.ErrDependency, bad, b)
		bad = b
		bad.Requires = []string{"a", "a"}
		invalid(manifest.ErrDependency, a, bad)
		bad = b
		bad.Config = a.Config
		invalid(rpc.Conflict, a, bad)
		bad = b
		bad.Config.Profile = "office"
		invalid(rpc.Validation, a, bad)
		bad = b
		bad.Config.Credential.SHA256[0] ^= 1
		invalid(rpc.Denied, a, bad)
		bad = b
		bad.Config.Directory = filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(b.Config.Directory, bad.Config.Directory); err != nil {
			t.Fatal(err)
		}
		invalid(rpc.Denied, a, bad)
		change(t, a, false)
		invalid(manifest.ErrDependency, a, b)
		change(t, a, true)
		if err := b.Config.Supervisor.UpdateTrust(2, nil); err != nil {
			t.Fatal(err)
		}
		invalid(manifest.ErrUntrusted, a, b)
		for _, r := range []modulehost.Registration{a, b} {
			if st := load(t, r); st.Policy != (lifecycle.Policy{}) || st.Running || st.Failures != 0 {
				t.Fatal(st)
			}
		}
	})
	t.Run("changed intent and partial start", func(t *testing.T) {
		a, b := slot(t, "provider", bin), slot(t, "client", bin, "provider")
		g := discover(t, b, a)
		change(t, b, true)
		if err := g.Start(t.Context()); !errors.Is(err, rpc.Conflict) {
			t.Fatal("stale graph", err)
		}
		if st := load(t, a); st.Running || st.Failures != 0 {
			t.Fatal(st)
		}
		if st := load(t, b); st.Running || st.Policy != (lifecycle.Policy{}) {
			t.Fatal(st)
		}
		if err := g.Check(t.Context()); !errors.Is(err, rpc.Unavailable) {
			t.Fatal(err)
		}
	})
	t.Run("disabled slot changes require rediscovery", func(t *testing.T) {
		p := slot(t, "provider", bin)
		change(t, p, false)
		g := discover(t, p)
		change(t, p, true)
		if err := g.Start(t.Context()); !errors.Is(err, rpc.Conflict) {
			t.Fatal(err)
		}
		if st := load(t, p); st.Running || st.Policy != (lifecycle.Policy{}) {
			t.Fatal(st)
		}
	})
	t.Run("restart affected subgraph only", func(t *testing.T) {
		p := slot(t, "provider", broken)
		b := slot(t, "b", bin, "provider")
		a := slot(t, "a", bin, "b")
		independent := slot(t, "independent", bin)
		disabled := slot(t, "disabled", bin)
		change(t, disabled, false)
		var stops []string
		observe := func(r *modulehost.Registration) {
			orig := r.Config.Allow
			r.Config.Allow = func(method rpc.Method, profile, id string) bool {
				if method == rpc.Stop && (len(stops) == 0 || stops[len(stops)-1] != r.ID) {
					stops = append(stops, r.ID)
				}
				return orig(method, profile, id)
			}
		}
		observe(&a)
		observe(&b)
		g := discover(t, independent, a, disabled, b, p)
		stops = nil
		a.Requires[0] = "changed"
		if g.RequiredProfile() != "home" {
			t.Fatal("wrong profile")
		}
		reports := g.Status()
		for i, id := range []string{"provider", "b", "a", "disabled", "independent"} {
			if reports[i].ID != id || reports[i].Health != lifecycle.Stopped {
				t.Fatal(reports)
			}
		}
		reports[0].ID = "corrupt"
		if err := g.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := g.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		reports = g.Status()
		if reports[0].ID != "provider" || reports[0].Failures != 1 || reports[0].LastFailure != rpc.Unavailable || !slices.Equal(stops, []string{"a", "b"}) {
			t.Fatal(reports, stops)
		}
		for i, n := range []uint32{2, 2, 2, 0, 1} {
			if reports[i].Starts != n || (reports[i].Health == lifecycle.Ready) != (n > 0) {
				t.Fatal(reports)
			}
		}
		if err := g.Check(t.Context()); !errors.Is(err, modulehost.ErrExhausted) {
			t.Fatal("expected exhaustion", err)
		}
		if r := g.Status()[0]; r.Health != lifecycle.Degraded || !r.Exhausted || r.Failures != 2 {
			t.Fatal(r)
		}
		for _, r := range []modulehost.Registration{a, b, independent, disabled} {
			if st := load(t, r); st.Running || st.Failures != 0 {
				t.Fatal(st)
			}
		}
		if err := discover(t, p).Start(t.Context()); !errors.Is(err, modulehost.ErrExhausted) {
			t.Fatal("budget reset", err)
		}
	})
	t.Run("deadline and revocation", func(t *testing.T) {
		p := slot(t, "provider", broken)
		p.Config.Policy.InitialBackoff = time.Minute
		g := discover(t, p)
		if err := g.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := g.Check(ctx); !errors.Is(err, modulehost.ErrBackoff) || ctx.Err() != nil {
			t.Fatal(err, ctx.Err())
		}
		if st := load(t, p); st.Running || st.Failures != 1 || st.RetryAfter.IsZero() {
			t.Fatal(st)
		}
		// If the trust supervisor is closed during a pending backoff, an
		// old reservation cannot be used to retry this admission failure.
		g = discover(t, p)
		if err := p.Config.Supervisor.Close(); err != nil {
			t.Fatal(err)
		}
		if err := g.Start(ctx); !errors.Is(err, rpc.Unavailable) || errors.Is(err, modulehost.ErrBackoff) {
			t.Fatal(err)
		}
		p = slot(t, "provider", bin)
		g = discover(t, p)
		if err := g.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := p.Config.Supervisor.UpdateTrust(2, nil); err != nil {
			t.Fatal(err)
		}
		if err := g.Check(t.Context()); err == nil {
			t.Fatal("revoked slot admitted")
		}
		if st := load(t, p); st.Running || st.Failures != 0 || g.Status()[0].Starts != 1 {
			t.Fatal(st)
		}
	})
}
