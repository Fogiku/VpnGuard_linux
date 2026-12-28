package modulehost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/moduleipc"
	"vpnguard/internal/core/moduleloader"
)

func testIntent(t *testing.T) (string, Desired, lifecycle.Policy, lifecycle.Call) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	d := Desired{Profile: "home", Generation: 1, ManifestSHA256: [32]byte{1}, Enabled: true}
	p := lifecycle.Policy{CallTimeout: time.Second, InitialBackoff: time.Minute, MaxBackoff: 2 * time.Minute, MaxRestarts: 2}
	call := lifecycle.Call{ModuleID: "probe", OperationID: "restore", CorrelationID: "session"}
	return dir, d, p, call
}

func permitProbe(_ rpc.Method, profile, id string) bool { return profile == "home" && id == "probe" }

func mustState(t *testing.T, dir string) State {
	t.Helper()
	state, err := LoadDesired(dir)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestDesiredGenerationModeAndPackage(t *testing.T) {
	dir, d, _, _ := testIntent(t)
	if _, err := LoadDesired(dir); !errors.Is(err, ErrNoDesired) {
		t.Fatal(err)
	}
	if err := CommitDesired(dir, 0, d); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Desired){
		func(d *Desired) { d.Generation = 1; d.Enabled = false },
		func(d *Desired) { d.ManifestSHA256[0]++ },
		func(d *Desired) { d.Profile = "away" },
		func(d *Desired) { d.Generation = 1 << 53 },
		func(d *Desired) { d.ManifestSHA256 = [32]byte{} },
	} {
		next := d
		next.Generation++
		change(&next)
		if err := CommitDesired(dir, 1, next); err == nil {
			t.Fatal("invalid update", next)
		}
		if got := mustState(t, dir); got != (State{Desired: d}) {
			t.Fatal(got)
		}
	}
	d.Enabled = false
	d.Generation++
	if err := CommitDesired(dir, 0, d); !errors.Is(err, rpc.Conflict) {
		t.Fatal(err)
	}
	if err := CommitDesired(dir, 1, d); err != nil {
		t.Fatal(err)
	}
	d.Generation++
	d.Enabled = true
	d.ManifestSHA256[0]++
	if err := CommitDesired(dir, 2, d); err != nil {
		t.Fatal(err)
	}
	if got := mustState(t, dir); got != (State{Desired: d}) {
		t.Fatal(got)
	}
}

func TestDesiredFailClosed(t *testing.T) {
	for _, fault := range []string{"checksum", "truncated", "excess", "link", "mode", "directory", "hardlink"} {
		t.Run(fault, func(t *testing.T) {
			dir, d, p, call := testIntent(t)
			if err := CommitDesired(dir, 0, d); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, desiredFile)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "checksum":
				b[0] ^= 1
				err = os.WriteFile(path, b, 0600)
			case "truncated":
				err = os.WriteFile(path, b[:len(b)-1], 0600)
			case "excess":
				err = os.WriteFile(path, make([]byte, 4097), 0600)
			case "link":
				if err = os.Rename(path, path+".real"); err == nil {
					err = os.Symlink(path+".real", path)
				}
			case "hardlink":
				err = os.Link(path, path+".other")
			case "mode":
				err = os.Chmod(path, 0640)
			case "directory":
				err = os.Chmod(dir, 0750)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := LoadDesired(dir); err == nil {
				t.Fatal("read invalid state")
			}
			if err := CommitDesired(dir, 0, d); err == nil {
				t.Fatal("overwrote invalid state")
			}
			if _, err := Resume(t.Context(), dir, nil, d.Profile, p, permitProbe, call); err == nil || errors.Is(err, moduleloader.ErrEmpty) {
				t.Fatal("attempted restore", err)
			}
		})
	}
}

func TestDesiredStartAdmissionAndFailure(t *testing.T) {
	dir, d, p, call := testIntent(t)
	if err := CommitDesired(dir, 0, d); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Resume(cancelled, dir, nil, d.Profile, p, permitProbe, call); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Resume(ctx, dir, nil, "away", p, permitProbe, call); !errors.Is(err, rpc.Conflict) {
		t.Fatal(err)
	}
	deny := func(rpc.Method, string, string) bool { return false }
	if _, err := Resume(ctx, dir, nil, d.Profile, p, deny, call); !errors.Is(err, rpc.Denied) {
		t.Fatal(err)
	}
	if _, err := ResumeWithIsolation(ctx, dir, nil, d.Profile, p, permitProbe, call, moduleipc.Isolation{RequireCgroup: true}); !errors.Is(err, rpc.Denied) {
		t.Fatal(err)
	}
	if got := mustState(t, dir); got != (State{Desired: d}) {
		t.Fatal(got)
	}
	if _, err := Resume(ctx, dir, nil, d.Profile, p, permitProbe, call); !errors.Is(err, moduleloader.ErrEmpty) {
		t.Fatal(err)
	}
	s := mustState(t, dir)
	if s.Running || s.Failures != 1 || !s.RetryAfter.After(time.Now()) {
		t.Fatal(s)
	}
	if _, err := Resume(ctx, dir, nil, d.Profile, p, permitProbe, call); !errors.Is(err, ErrBackoff) {
		t.Fatal(err)
	}
	if err := CommitDesired(dir, 0, d); err != nil {
		t.Fatal(err)
	}
	if got := mustState(t, dir); got != s {
		t.Fatal(got)
	}
	p.MaxRestarts++
	if _, err := Resume(ctx, dir, nil, d.Profile, p, permitProbe, call); !errors.Is(err, rpc.Conflict) {
		t.Fatal(err)
	}
}

// Reopen a committed marker exactly as it is left by a dead host. Advancing
// a synthetic clock avoids sleeps across several exponential backoff windows.
func TestDesiredCrashBudget(t *testing.T) {
	dir, d, p, call := testIntent(t)
	if err := CommitDesired(dir, 0, d); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	attempt := func(expected error, clean bool) {
		t.Helper()
		l, err := lockIntent(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		s, err := l.read()
		if err != nil {
			t.Fatal(err)
		}
		if err := l.reserve(&s, p, false, now); !errors.Is(err, expected) {
			t.Fatal(err, expected, s)
		}
		if expected == nil {
			if err := CommitDesired(dir, d.Generation, d); err == nil {
				t.Fatal("concurrent update")
			}
			if clean {
				if err := l.finish(s, false, now); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for i := 1; i <= 3; i++ {
		attempt(nil, false)
		if s := mustState(t, dir); !s.Running || int(s.Failures) != i-1 {
			t.Fatal(i, s)
		}
		if i == 3 {
			attempt(ErrExhausted, false)
			break
		}
		attempt(ErrBackoff, false)
		s := mustState(t, dir)
		if s.Running || int(s.Failures) != i || !s.RetryAfter.Equal(now.Add(time.Duration(i)*time.Minute)) {
			t.Fatal(i, s)
		}
		now = s.RetryAfter.Add(-time.Nanosecond)
		attempt(ErrBackoff, false)
		now = s.RetryAfter
		attempt(nil, true)
		if got := mustState(t, dir); got.Running || int(got.Failures) != i || !got.RetryAfter.IsZero() {
			t.Fatal(got)
		}
	}
	d.Generation++
	if err := CommitDesired(dir, 1, d); err != nil {
		t.Fatal(err)
	}
	if _, err := Resume(t.Context(), dir, nil, d.Profile, p, permitProbe, call); !errors.Is(err, ErrExhausted) {
		t.Fatal(err)
	}
	if s := mustState(t, dir); s.Failures != 3 || !s.Exhausted || !s.RetryAfter.IsZero() {
		t.Fatal(s)
	}
	d.Generation++
	d.Enabled = false
	if err := CommitDesired(dir, 2, d); err != nil {
		t.Fatal(err)
	}
	d.Generation++
	d.Enabled = true
	if err := CommitDesired(dir, 3, d); err != nil {
		t.Fatal(err)
	}
	if s := mustState(t, dir); s != (State{Desired: d}) {
		t.Fatal(s)
	}
}

func TestResumeRejectsIsolationDowngrade(t *testing.T) {
	dir, d, p, call := testIntent(t)
	for _, state := range []State{
		{Desired: d, Policy: p, RequireCgroup: true},
		{Desired: d, Policy: p, RequireNamespaces: true},
	} {
		lock, err := lockIntent(dir)
		if err != nil {
			t.Fatal(err)
		}
		err = errors.Join(lock.write(state), lock.Close())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Resume(t.Context(), dir, nil, d.Profile, p, permitProbe, call); !errors.Is(err, rpc.Denied) {
			t.Fatalf("weakened isolation: %v", err)
		}
		if got := mustState(t, dir); got != state {
			t.Fatal("denied startup changed the budget", got)
		}
	}
}

func TestFilesystemAccountSurvivesUpgrade(t *testing.T) {
	dir, d, p, call := testIntent(t)
	state := State{Desired: d, Policy: p, FilesystemUID: 12001, FilesystemGID: 12002}
	lock, err := lockIntent(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(lock.write(state), lock.Close()); err != nil {
		t.Fatal(err)
	}
	d.Enabled = false
	d.Generation++
	if err = CommitDesired(dir, 1, d); err != nil {
		t.Fatal(err)
	}
	d.Enabled = true
	d.Generation++
	d.ManifestSHA256[0]++
	if err = CommitDesired(dir, 2, d); err != nil {
		t.Fatal(err)
	}
	state.Desired, state.Policy = d, lifecycle.Policy{}
	for _, isolation := range []moduleipc.Isolation{
		{},
		{RequireFilesystem: true},
		{RequireFilesystem: true, FilesystemUID: state.FilesystemUID + 1, FilesystemGID: state.FilesystemGID},
		{RequireFilesystem: true, FilesystemUID: state.FilesystemUID, FilesystemGID: state.FilesystemGID + 1},
	} {
		if m, err := ResumeWithIsolation(t.Context(), dir, nil, d.Profile, p, permitProbe, call, isolation); m != nil || !errors.Is(err, rpc.Denied) {
			t.Fatal("weakened filesystem policy", err)
		}
		if got := mustState(t, dir); got != state {
			t.Fatal("denied startup changed the account or restart budget", got)
		}
	}
	state.FilesystemUID = 0
	if _, err := encodeState(state); !errors.Is(err, ErrInvalidState) {
		t.Fatal("accepted incomplete account pin", err)
	}
}

func TestIsolationPinsSurviveDisableAndUpgrade(t *testing.T) {
	for _, flags := range []struct{ cgroup, namespaces bool }{{true, false}, {false, true}, {true, true}} {
		dir, d, p, call := testIntent(t)
		s := State{Desired: d, Policy: p, Failures: 1, RequireCgroup: flags.cgroup, RequireNamespaces: flags.namespaces}
		if flags.cgroup {
			s.MaxTasks = 32
		}
		l, err := lockIntent(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(l.write(s), l.Close()); err != nil {
			t.Fatal(err)
		}
		for _, enabled := range []bool{false, true} {
			d.Enabled = enabled
			d.Generation++
			if enabled {
				d.ManifestSHA256[0]++
			}
			if err := CommitDesired(dir, d.Generation-1, d); err != nil {
				t.Fatal(err)
			}
			want := State{Desired: d, RequireCgroup: flags.cgroup, MaxTasks: s.MaxTasks, RequireNamespaces: flags.namespaces}
			if got := mustState(t, dir); got != want {
				t.Fatalf("isolation pins changed: %+v", got)
			}
		}
		if m, err := Resume(t.Context(), dir, nil, d.Profile, p, permitProbe, call); m != nil || !errors.Is(err, rpc.Denied) {
			t.Fatalf("weakened resume: %v", err)
		}
	}
}

func TestRejectUnavailableTaskControlBeforeReservation(t *testing.T) {
	dir, d, p, call := testIntent(t)
	if err := CommitDesired(dir, 0, d); err != nil {
		t.Fatal(err)
	}
	fake, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	for _, iso := range []moduleipc.Isolation{
		{MaxTasks: 32},
		{Cgroup: fake, RequireCgroup: true, MaxTasks: 32},
	} {
		if m, err := ResumeWithIsolation(t.Context(), dir, nil, d.Profile, p, permitProbe, call, iso); m != nil || !errors.Is(err, rpc.Denied) {
			t.Fatalf("unavailable cgroup accepted: %v", err)
		}
		if got := mustState(t, dir); got != (State{Desired: d}) {
			t.Fatal("host configuration failure changed restart state", got)
		}
	}
	if _, err := encodeState(State{Desired: d, MaxTasks: 32}); !errors.Is(err, ErrInvalidState) {
		t.Fatal("accepted detached task pin", err)
	}
}

func TestStrictServiceRequiresEveryControl(t *testing.T) {
	dir, d, p, call := testIntent(t)
	s, err := NewTrustSupervisor(1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	base := moduleipc.Isolation{RequireFilesystem: true, FilesystemUID: 938, FilesystemGID: 938, PermanentName: "vgprobe-1", RequireNamespaces: true, RequireCgroup: true, MaxTasks: 32, Cgroup: f}
	for name, omit := range map[string]func(*moduleipc.Isolation){
		"filesystem":        func(i *moduleipc.Isolation) { i.RequireFilesystem = false },
		"uid":               func(i *moduleipc.Isolation) { i.FilesystemUID = 0 },
		"gid":               func(i *moduleipc.Isolation) { i.FilesystemGID++ },
		"permanent account": func(i *moduleipc.Isolation) { i.PermanentName = "" },
		"temporary account": func(i *moduleipc.Isolation) { i.FilesystemUID = 61184; i.FilesystemGID = 61184 },
		"namespace":         func(i *moduleipc.Isolation) { i.RequireNamespaces = false },
		"cgroup":            func(i *moduleipc.Isolation) { i.RequireCgroup = false },
		"task ceiling":      func(i *moduleipc.Isolation) { i.MaxTasks = 0 },
		"descriptor":        func(i *moduleipc.Isolation) { i.Cgroup = nil },
	} {
		t.Run(name, func(t *testing.T) {
			test := base
			omit(&test)
			svc, err := NewService(ServiceConfig{Supervisor: s, Directory: dir, Profile: d.Profile, Policy: p, Allow: permitProbe, Call: call, Isolation: test})
			if svc != nil || !errors.Is(err, rpc.Denied) {
				t.Fatal("admitted missing control", err)
			}
		})
	}
}
