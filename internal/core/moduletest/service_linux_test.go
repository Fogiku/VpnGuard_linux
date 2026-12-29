package moduletest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleipc"
	"vpnguard/internal/core/moduleloader"
)

func serviceFixture(t *testing.T, binary, version string) modulehost.ServiceConfig {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir, secret := t.TempDir(), t.TempDir()
	must(os.Chmod(dir, 0700))
	must(os.Chmod(secret, 0700))
	artifact, err := os.ReadFile(binary)
	must(err)
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	trust := map[string]manifest.Key{"local": {Public: pub}}
	spec := manifest.NewV1("probe", version, "local", artifact, manifest.Limits{CPUMillis: 100, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
	raw, err := spec.Canonical()
	must(err)
	s, err := moduleloader.Open(dir, "probe", trust)
	must(err)
	must(s.Install(raw, artifact, ed25519.Sign(key, raw)))
	must(s.Close())
	d := modulehost.Desired{Profile: "home", Enabled: true, ManifestSHA256: sha256.Sum256(raw), Generation: 1}
	must(modulehost.CommitDesired(dir, 0, d))
	c, err := modulehost.InstallCredential(secret, d.Profile)
	must(err)
	sup, err := modulehost.NewTrustSupervisor(1, trust)
	must(err)
	t.Cleanup(func() { must(sup.Close()) })
	return modulehost.ServiceConfig{Directory: dir, Credential: c, Supervisor: sup, Profile: d.Profile,
		Policy: lifecycle.Policy{CallTimeout: 10 * time.Second, InitialBackoff: time.Second, MaxBackoff: time.Minute, MaxRestarts: 2},
		Allow:  func(_ rpc.Method, profile, id string) bool { return profile == "home" && id == "probe" },
		Call:   lifecycle.Call{ModuleID: "probe", OperationID: "start", CorrelationID: "test"}}
}

func TestServiceRevocationDuringAuthorization(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", bin, ".")
	build.Dir = "../../../modules/probe"
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("probe build: %v %s", err, out)
	}
	for _, phase := range []string{"before-start", "health", "stop"} {
		t.Run(phase, func(t *testing.T) {
			c := serviceFixture(t, bin, "1.0.0")
			revoke := phase == "before-start"
			c.Allow = func(_ rpc.Method, _, _ string) bool {
				if revoke {
					revoke = false
					if err := os.Chmod(filepath.Join(c.Credential.Dir, "probe.key"), 0640); err != nil {
						t.Error(err)
					}
				}
				return true
			}
			s, err := modulehost.NewPilotService(c)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			err = s.Start(t.Context())
			if phase != "before-start" {
				if err != nil {
					t.Fatal(err)
				}
				revoke = true
				if phase == "health" {
					err = s.Check(t.Context())
				} else {
					err = s.Stop(t.Context())
				}
			}
			if !errors.Is(err, rpc.Denied) {
				t.Fatal("credential was revoked inside the callback", err)
			}
			// Failure must close the slot before the caller's deferred Close.
			st, err := modulehost.LoadDesired(c.Directory)
			if err != nil || st.Running || phase == "before-start" && st.Failures != 0 {
				t.Fatal(st, err)
			}
		})
	}
}

// Run only in a systemd unit with a delegated, preconfigured private group.
// The fixture refuses to serve IPC unless its own filesystem probes fail.
func TestPermanentServiceCombined(t *testing.T) {
	unit := os.Getenv("VPNGUARD_COMBINED_UNIT")
	if unit == "" {
		t.Skip("requires check_probe_combined.sh")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	name := os.Getenv("VPNGUARD_COMBINED_ACCOUNT")
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if !moduleipc.ValidPermanentAccount(name, uid, gid) || unit != "vpnguard-ci-combined-"+strings.TrimPrefix(name, "vgprobe-")+".service" {
		t.Fatal("wrong service account")
	}
	parent := "/system.slice/" + unit
	raw, err := os.ReadFile("/proc/self/cgroup")
	must(err)
	if strings.TrimSpace(string(raw)) != "0::"+parent+"/harness" {
		t.Fatal("wrong delegation")
	}
	group := filepath.Join("/sys/fs/cgroup", parent, "service")
	fd, err := os.Open(group)
	must(err)
	defer fd.Close()
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(group, name))
		must(err)
		return strings.TrimSpace(string(b))
	}
	iso := moduleipc.Isolation{RequireFilesystem: true, FilesystemUID: uid, FilesystemGID: gid, PermanentName: name,
		RequireNamespaces: true, RequireCgroup: true, MaxTasks: 32, Cgroup: fd}
	must(iso.CheckFilesystem())
	if read("memory.max") != "67108864" || read("cpu.max") != "10000 100000" || read("pids.max") != "32" || read("cgroup.procs") != "" {
		t.Fatal("missing isolation")
	}
	ctx := t.Context()
	// Prove admission failure under the same real UID before even the
	// strict launcher is tried. Invalid secrets never spend a retry.
	bad := serviceFixture(t, os.Getenv("VPNGUARD_LANDLOCK_PROBE"), "1.0.9")
	bad.Isolation = iso
	bad.Credential.SHA256[0] ^= 1
	denied, err := modulehost.NewService(bad)
	must(err)
	if !errors.Is(denied.Start(ctx), rpc.Denied) || read("cgroup.procs") != "" {
		t.Fatal("broken credential admitted")
	}
	must(denied.Close())
	initial, err := modulehost.LoadDesired(bad.Directory)
	must(err)
	if initial.Running || initial.Failures != 0 || initial.Policy != (lifecycle.Policy{}) {
		t.Fatal("denied credential consumed a restart")
	}
	// Even on hosts that reject user namespaces, no process may start and
	// no restart budget may be spent if a controller is misconfigured.
	reject := func(c modulehost.ServiceConfig) {
		t.Helper()
		before, err := modulehost.LoadDesired(c.Directory)
		must(err)
		s, err := modulehost.NewService(c)
		must(err)
		err = s.Start(ctx)
		must(s.Close())
		if !errors.Is(err, rpc.Denied) || read("cgroup.procs") != "" {
			t.Fatal("weak isolation accepted", err)
		}
		after, err := modulehost.LoadDesired(c.Directory)
		must(err)
		if after != before {
			t.Fatal("host configuration failure changed restart state", after)
		}
	}
	preflight := serviceFixture(t, os.Getenv("VPNGUARD_LANDLOCK_PROBE"), "1.0.9")
	preflight.Isolation = iso
	for _, limit := range []struct{ file, value string }{
		{"memory.max", "134217728"}, {"cpu.max", "20000 100000"}, {"pids.max", "33"},
	} {
		path := filepath.Join(group, limit.file)
		previous := read(limit.file)
		must(os.WriteFile(path, []byte(limit.value), 0600))
		reject(preflight)
		must(os.WriteFile(path, []byte(previous), 0600))
	}
	// Opening the very same cgroup twice must not let two installations
	// share the budget, even when both were discovered while it was empty.
	duplicate, err := os.Open(group)
	must(err)
	defer duplicate.Close()
	other := serviceFixture(t, os.Getenv("VPNGUARD_LANDLOCK_PROBE"), "1.0.9")
	other.Isolation = iso
	other.Isolation.Cgroup = duplicate
	if g, err := modulehost.Discover(ctx, "home", []modulehost.Registration{{ID: "a", Config: preflight}, {ID: "b", Config: other}}); g != nil || !errors.Is(err, rpc.Conflict) {
		t.Fatal("duplicate cgroup admitted", err)
	}
	for _, scenario := range []string{"stop", "credential", "trust", "memory", "cpu", "tasks", "task-increase"} {
		c := serviceFixture(t, os.Getenv("VPNGUARD_LANDLOCK_PROBE"), "1.0.9")
		c.Isolation = iso
		s, err := modulehost.NewService(c)
		must(err)
		t.Cleanup(func() { must(s.Close()) })
		err = s.Start(ctx)
		if os.Getenv("VPNGUARD_EXPECT_NAMESPACE_REFUSAL") == "1" {
			if !errors.Is(err, rpc.Unavailable) || read("cgroup.procs") != "" {
				t.Fatal("expected unavailable and no process", err)
			}
			st, e := modulehost.LoadDesired(c.Directory)
			must(e)
			if st.Running || st.Failures != 1 || !st.RequireNamespaces || !st.RequireCgroup || st.MaxTasks != 32 || st.PermanentName != name {
				t.Fatal("refusal lost account, budget or policy", st)
			}
			weaker := c
			weaker.Isolation.MaxTasks++
			reject(weaker)
			t.Log("COMBINED_REFUSED strict service denied, no fallback")
			return
		}
		must(err)
		must(s.Check(ctx))
		pid := read("cgroup.procs")
		if n, e := strconv.Atoi(pid); e != nil || n <= 1 {
			t.Fatal("missing unique service process")
		}
		if scenario == "stop" {
			before, e := modulehost.LoadDesired(other.Directory)
			must(e)
			competitor, e := modulehost.NewService(other)
			must(e)
			denied := competitor.Start(ctx)
			must(competitor.Close())
			after, e := modulehost.LoadDesired(other.Directory)
			must(e)
			if !errors.Is(denied, rpc.Denied) || before != after || read("cgroup.procs") != pid {
				t.Fatal("occupied cgroup changed resident or restart budget", denied)
			}
			must(s.Check(ctx))
		}
		status, e := os.ReadFile("/proc/" + pid + "/status")
		must(e)
		for _, expected := range []string{"NoNewPrivs:\t1", "CapInh:\t0000000000000000", "CapEff:\t0000000000000000", "CapPrm:\t0000000000000000", "CapAmb:\t0000000000000000"} {
			if !strings.Contains(string(status), expected+"\n") {
				t.Fatal("missing process restriction", expected)
			}
		}
		for _, ns := range []string{"user", "net", "ipc", "pid"} {
			host, e := os.Readlink("/proc/self/ns/" + ns)
			must(e)
			child, e := os.Readlink("/proc/" + pid + "/ns/" + ns)
			must(e)
			if host == child {
				t.Fatal("shared namespace", ns)
			}
		}
		switch scenario {
		case "stop":
			must(s.Stop(ctx))
			must(s.Close())
			// A fresh service cannot raise the stored ceiling even with
			// an already compliant live cgroup. The original pin can restart.
			weaker := c
			weaker.Isolation.MaxTasks++
			reject(weaker)
			restarted, err := modulehost.NewService(c)
			must(err)
			t.Cleanup(func() { must(restarted.Close()) })
			must(restarted.Start(ctx))
			must(restarted.Check(ctx))
			must(restarted.Stop(ctx))
			must(restarted.Close())
		case "trust":
			must(c.Supervisor.UpdateTrust(2, nil))
			if s.Check(ctx) == nil {
				t.Fatal("trusted revoked instance")
			}
		case "credential":
			must(os.Chmod(filepath.Join(c.Credential.Dir, "probe.key"), 0640))
			if !errors.Is(s.Check(ctx), rpc.Denied) {
				t.Fatal("revocation not enforced")
			}
		default:
			control := map[string]string{"memory": "memory.max", "cpu": "cpu.max", "tasks": "pids.max", "task-increase": "pids.max"}[scenario]
			path := filepath.Join(group, control)
			previous := read(control)
			value := "max"
			if scenario == "task-increase" {
				value = "33"
			}
			must(os.WriteFile(path, []byte(value), 0600))
			err = s.Check(ctx)
			must(os.WriteFile(path, []byte(previous), 0600))
			if err == nil {
				t.Fatal("accepted weakened ceiling", control)
			}
		}
		if read("cgroup.procs") != "" {
			t.Fatal("leaked child", scenario)
		}
		st, err := modulehost.LoadDesired(c.Directory)
		must(err)
		if st.Running || !st.RequireCgroup || st.MaxTasks != 32 || !st.RequireNamespaces || st.PermanentName != name {
			t.Fatal("lost isolation pin", st)
		}
		must(s.Close())
	}
	t.Log("COMBINED_CONFIRMED permanent account, credential, namespaces, Landlock, cgroup and lifecycle")
}
