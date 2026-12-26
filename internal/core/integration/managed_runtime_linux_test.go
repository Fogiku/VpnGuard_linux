package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/authn"
	"vpnguard/internal/core/config"
	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleloader"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/runtimehost"
	"vpnguard/internal/core/store"
)

// The executable entry point remains module-free. Exercise the opt-in host
// adapter with the real profile, signed ELF, RPC and durable restart slot.
func TestManagedRuntime(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "pilot")
	must(runtimehost.Init(ctx, root))
	binary := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", binary, ".")
	build.Dir = "../../../modules/probe"
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("probe build: %v %s", err, out)
	}
	image, err := os.ReadFile(binary)
	must(err)
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"test": {Public: pub}}
	spec := manifest.NewV1("probe", "1.0.0", "test", image, manifest.Limits{CPUMillis: 100, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
	raw, err := spec.Canonical()
	must(err)
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	store, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	must(store.Install(raw, image, ed25519.Sign(key, raw)))
	must(store.Close())
	d := modulehost.Desired{Profile: "home", Generation: 1, Enabled: true, ManifestSHA256: sha256.Sum256(raw)}
	must(modulehost.CommitDesired(dir, 0, d))
	s, err := modulehost.NewTrustSupervisor(1, trust)
	must(err)
	defer s.Close()
	install := func() modulehost.Credential {
		base := t.TempDir()
		must(os.Chmod(base, 0700))
		c, err := modulehost.InstallCredential(base, d.Profile)
		must(err)
		return c
	}
	c := install()
	cfg := modulehost.ServiceConfig{
		Supervisor: s, Directory: dir, Profile: d.Profile, Credential: c,
		Call:   lifecycle.Call{ModuleID: "probe", OperationID: "boot", CorrelationID: "runtime"},
		Policy: lifecycle.Policy{CallTimeout: 3 * time.Second, InitialBackoff: time.Second, MaxBackoff: time.Minute, MaxRestarts: 2},
		Allow:  func(_ rpc.Method, profile, id string) bool { return profile == d.Profile && id == "probe" },
	}
	var events []kernel.State
	run := func(revoke bool) error {
		events = nil
		svc, err := modulehost.NewPilotService(cfg)
		must(err)
		work, stop := context.WithTimeout(ctx, 12*time.Second)
		defer stop()
		return runtimehost.Run(work, root, svc, func(event runtimehost.Event) error {
			events = append(events, event.State)
			if event.State == kernel.Ready {
				if _, err := modulehost.LoadDesired(dir); err == nil {
					return errors.New("ready before the probe acquired the slot")
				}
				if revoke {
					return os.Chmod(filepath.Join(cfg.Credential.Dir, "probe.key"), 0640)
				}
				stop()
			}
			return nil
		})
	}
	cfg.Credential.SHA256[0] ^= 1
	if err := run(false); !errors.Is(err, rpc.Denied) || len(events) != 0 {
		t.Fatal("ready without the installation credential", err, events)
	}
	cfg.Credential = c
	for range 2 {
		must(run(false))
		state, err := modulehost.LoadDesired(dir)
		must(err)
		if state.Running || state.Failures != 0 || !slices.Equal(events, []kernel.State{kernel.Ready, kernel.Stopped}) {
			t.Fatal("unclean release", state, events)
		}
	}
	t.Run("fleet", func(t *testing.T) {
		testManagedFleet(t, cfg)
	})
	t.Run("authorized", func(t *testing.T) { testAuthorizedGroup(t, cfg) })
	rotated := install()
	cfg.Credential.Dir = rotated.Dir
	if err := run(false); !errors.Is(err, rpc.Denied) || len(events) != 0 {
		t.Fatal("substituted credential accepted", err, events)
	}
	cfg.Credential = rotated
	if err := run(true); !errors.Is(err, rpc.Denied) || !slices.Equal(events, []kernel.State{kernel.Ready}) {
		t.Fatal("revocation not reported", err, events)
	}
	state, err := modulehost.LoadDesired(dir)
	must(err)
	if state.Running || state.Failures != 1 {
		t.Fatal("unclean shutdown not recorded", state)
	}
	secret, err := os.ReadFile(filepath.Join(rotated.Dir, "probe.key"))
	must(err)
	intent, err := os.ReadFile(filepath.Join(dir, "desired.v1"))
	must(err)
	if bytes.Contains(intent, secret) {
		t.Fatal("credential leaked into recovery state")
	}
}

// Use the same signed executable and persisted restart slot as single-profile
// startup. No credentials or module-owned data are copied between scopes.
func testManagedFleet(t *testing.T, cfg modulehost.ServiceConfig) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	fleet := filepath.Join(t.TempDir(), "fleet")
	other := filepath.Join(t.TempDir(), "other")
	if err := runtimehost.InitFleet(ctx, other, []string{"office"}); err != nil {
		t.Fatal(err)
	}
	if err := runtimehost.InitFleet(ctx, fleet, []string{"office", "home"}); err != nil {
		t.Fatal(err)
	}
	if err := runtimehost.SetProfile(ctx, fleet, "office", 0, 4, 120, "edit"); err != nil {
		t.Fatal(err)
	}
	run := func(dir string) ([]kernel.State, error) {
		svc, err := modulehost.DiscoverPilot(ctx, cfg.Profile, []modulehost.Registration{{ID: "measure", Config: cfg}})
		if err != nil {
			t.Fatal(err)
		}
		var states []kernel.State
		work, stop := context.WithCancel(ctx)
		defer stop()
		err = runtimehost.RunFleet(work, dir, []runtimehost.Service{svc}, func(e runtimehost.FleetEvent) error {
			states = append(states, e.State)
			want := []runtimehost.ProfileState{{Scope: "home", Generation: 1}, {Scope: "office", Revision: 1, Generation: 2}}
			if !slices.Equal(e.Profiles, want) {
				return errors.New("profile isolation lost")
			}
			if e.State == kernel.Ready {
				status := svc.Status()
				if len(status) != 1 || status[0].Starts != 1 || status[0].Health != lifecycle.Ready {
					return errors.New("unverified group reported ready")
				}
				if _, err := modulehost.LoadDesired(cfg.Directory); err == nil {
					return errors.New("probe not running at fleet readiness")
				}
				if err := runtimehost.SetProfile(ctx, fleet, "office", 1, 5, 120, "racing"); !errors.Is(err, store.ErrBusy) {
					return errors.New("second writer was not fenced")
				}
				stop()
			}
			return nil
		})
		return states, err
	}
	if states, err := run(other); !errors.Is(err, operation.ErrInvalid) || len(states) != 0 {
		t.Fatal("foreign profile", states, err)
	}
	for range 2 {
		if states, err := run(fleet); err != nil || !slices.Equal(states, []kernel.State{kernel.Ready, kernel.Stopped}) {
			t.Fatal("fleet readiness", states, err)
		}
		state, err := modulehost.LoadDesired(cfg.Directory)
		if err != nil || state.Running || state.Failures != 0 {
			t.Fatal("fleet release", state, err)
		}
	}
}

// Exercise the real credential-bound Unix session, signed child, exclusive
// SQLite owner, scoped operation and in-session revocation in one lifecycle.
func testAuthorizedGroup(t *testing.T, cfg modulehost.ServiceConfig) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	root := filepath.Join(t.TempDir(), "control")
	if err := runtimehost.InitFleet(ctx, root, []string{"office", "home"}); err != nil {
		t.Fatal(err)
	}
	grant := authn.Account{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.User, Name: "operator", Profiles: map[string]authn.Role{"home": {Rights: pilot.ApplyPolicy | pilot.ViewProfile | pilot.ReadHistory}}}
	authority, err := authn.New([]authn.Account{grant})
	if err != nil {
		t.Fatal(err)
	}
	session := operatorSession(t, authority)
	group, err := modulehost.DiscoverPilot(ctx, "home", []modulehost.Registration{{ID: "probe", Config: cfg}})
	if err != nil {
		t.Fatal(err)
	}
	var saved *pilot.AuthorizedFleet
	err = runtimehost.RunAuthorizedFleet(ctx, root, []runtimehost.Service{group}, pilot.Maintenance{}, session.Access, func(work context.Context, f *pilot.AuthorizedFleet) error {
		saved = f
		reports := group.Status()
		if len(reports) != 1 || reports[0].Health != lifecycle.Ready {
			return errors.New("served before module readiness")
		}
		if _, e := f.Status(work, "office"); !errors.Is(e, pilot.ErrDenied) {
			return errors.New("unauthorized inventory")
		}
		req := config.Request{Reason: "signed service", Settings: pool(4)}
		plan, e := f.Preview(work, "home", req)
		if e != nil {
			return e
		}
		sub := pilot.Submission{Request: req, Digest: plan.Digest, Token: "control", Deadline: time.Now().Add(5 * time.Second)}
		if _, e := f.Submit(work, "office", sub); !errors.Is(e, pilot.ErrDenied) {
			return errors.New("cross-profile write")
		}
		ch, e := f.Submit(work, "home", sub)
		if e != nil {
			return e
		}
		if result := <-ch; result.Err != nil || result.Phase != operation.Committed {
			return errors.New("scoped write failed")
		}
		page, e := f.History(work, "home", 0, 2)
		if e != nil || len(page.Entries) != 1 || page.Entries[0].Change.Actor != "user_operator" {
			return errors.New("wrong operator attribution")
		}
		if e = authority.Replace([]authn.Account{grant}); e != nil {
			return e
		}
		if _, e := f.Submit(work, "home", sub); !errors.Is(e, pilot.ErrDenied) {
			return errors.New("revoked grant replayed")
		}
		if _, _, e := f.PreviewRestore(work, "home", 0, 1, "review"); !errors.Is(e, pilot.ErrDenied) {
			return errors.New("revoked history exposed")
		}
		return nil
	})
	if err != nil || saved == nil {
		t.Fatal("session", err)
	}
	if _, err := saved.Status(ctx, "home"); !errors.Is(err, pilot.ErrDenied) {
		t.Fatal("expired handle", err)
	}
	if err := runtimehost.SetProfile(ctx, root, "home", 1, 5, 120, "after"); err != nil {
		t.Fatal(err)
	}
}
