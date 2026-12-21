package moduleipc

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

func TestIsolatedProbeLimits(t *testing.T) {
	p := probe(t)
	ctx := t.Context()
	r := request()
	_, err := p.Start(ctx, r)
	must(t, err)
	pid := p.child.cmd.Process.Pid
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	threads, err := os.ReadDir(filepath.Join(dir, "task"))
	must(t, err)
	if len(threads) == 0 {
		t.Fatal("no threads")
	}
	for _, thread := range threads {
		status, err := os.ReadFile(filepath.Join(dir, "task", thread.Name(), "status"))
		must(t, err)
		for _, expected := range []string{"NoNewPrivs:\t1", "CapInh:\t0000000000000000", "CapPrm:\t0000000000000000", "CapEff:\t0000000000000000", "CapAmb:\t0000000000000000"} {
			if !strings.Contains(string(status), expected+"\n") {
				t.Fatal(thread.Name(), expected)
			}
		}
	}
	for _, tc := range []struct {
		resource int
		max      uint64
	}{
		{unix.RLIMIT_NOFILE, 32}, {unix.RLIMIT_CORE, 0}, {unix.RLIMIT_FSIZE, 0},
	} {
		var got unix.Rlimit
		must(t, unix.Prlimit(pid, tc.resource, nil, &got))
		if got.Cur != tc.max || got.Max != tc.max {
			t.Fatal(tc.resource, got)
		}
	}
	pg, err := unix.Getpgid(pid)
	must(t, err)
	if pg != pid {
		t.Fatal("inherited process group")
	}
	env, err := os.ReadFile(filepath.Join(dir, "environ"))
	must(t, err)
	if string(env) != "GOMEMLIMIT=64MiB\x00GOMAXPROCS=1\x00" {
		t.Fatal("unexpected environment")
	}
	fds, err := os.ReadDir(filepath.Join(dir, "fd"))
	must(t, err)
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
		must(t, err)
		if strings.Contains(target, "memfd:vpnguard-module") {
			t.Fatal("inherited executable descriptor")
		}
	}
	must(t, p.Stop(ctx, r))
}

func TestIsolationRequiresDelegation(t *testing.T) {
	p := probe(t)
	dir := t.TempDir()
	for name, value := range map[string]string{"memory.max": "67108864", "cpu.max": "10000 100000", "pids.max": "64"} {
		must(t, os.WriteFile(filepath.Join(dir, name), []byte(value), 0600))
	}
	f, err := os.Open(dir)
	must(t, err)
	defer f.Close()
	for _, isolation := range []Isolation{{RequireCgroup: true}, {RequireCgroup: true, Cgroup: f}, {Cgroup: f}} {
		if got, err := NewWithIsolation(p.installed, time.Second, isolation); err != rpc.Denied || got != nil {
			t.Fatal("accepted missing or fake cgroup", err)
		}
	}
	// A stale descriptor between verification and Start must fail closed.
	p.isolation = Isolation{RequireCgroup: true, Cgroup: f}
	must(t, f.Close())
	if _, err := p.Start(t.Context(), request()); err == nil || p.child != nil {
		t.Fatal("unexpected fallback", err)
	}
}

func TestIsolationControllerLimits(t *testing.T) {
	l := manifest.Limits{MemoryMiB: 64, CPUMillis: 125}
	if !groupLimits(l, "67108864", "12500 100000", "32") || !groupLimits(l, "123456", "10000 100000", "16") {
		t.Fatal("valid ceiling rejected")
	}
	for _, tc := range [][3]string{
		{"max", "1000 100000", "32"},
		{"67108865", "1000 100000", "32"},
		{"1", "12501 100000", "32"},
		{"1", "max 100000", "32"},
		{"1", "1000 0", "32"},
		{"1", "1000 100000", "max"},
		{"1", "1000 100000", "0"},
		{"1", "18446744073709551615 100000", "32"},
		{"1", "10000 100000 trailing", "32"},
	} {
		if groupLimits(l, tc[0], tc[1], tc[2]) {
			t.Fatal(tc)
		}
	}
}

func TestIsolationLauncherRejectsUnsealedFile(t *testing.T) {
	p := probe(t)
	cmd, err := p.command()
	must(t, err)
	file, err := os.CreateTemp(t.TempDir(), "unsealed")
	must(t, err)
	defer file.Close()
	_, err = file.WriteString("#!/bin/sh\nexit 0\n")
	must(t, err)
	must(t, file.Chmod(0500))
	must(t, file.Close())
	file, err = os.Open(file.Name())
	must(t, err)
	defer file.Close()
	cmd.ExtraFiles = []*os.File{file}
	if err = cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 126 {
		t.Fatal("expected failure before module execution", err)
	}
}

func TestStrictNamespaces(t *testing.T) {
	p := probe(t)
	p.isolation = Isolation{RequireNamespaces: true}
	cmd, err := p.command()
	must(t, err)
	want := uintptr(unix.CLONE_NEWUSER | unix.CLONE_NEWNET | unix.CLONE_NEWPID | unix.CLONE_NEWIPC)
	if cmd.SysProcAttr.Cloneflags != want || cmd.SysProcAttr.GidMappingsEnableSetgroups {
		t.Fatal("incomplete namespace policy")
	}
	// Some CI machines disallow CLONE_NEWUSER. Check explicitly, without
	// treating a failure in the IPC handler as proof of kernel enforcement.
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	if err := cmd.Start(); err != nil {
		if os.IsPermission(err) || errors.Is(err, unix.EROFS) {
			t.Logf("kernel refused isolated launch: %v", err)
			if _, err := p.Start(t.Context(), request()); err == nil || p.child != nil {
				t.Fatal("unsafe fallback to shared namespaces")
			}
			return
		}
		t.Fatal(err)
	}
	// An EOF before any request must come from the signed probe. Starting
	// the launcher alone does not establish that it could exec the image.
	var status *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &status) || status.ExitCode() != 1 || strings.TrimSpace(diagnostic.String()) != string(rpc.Unavailable) {
		t.Fatalf("namespace preflight: %v, stderr %.300q", err, diagnostic.String())
	}
	_, err = p.Start(t.Context(), request())
	must(t, err)
	pid := strconv.Itoa(p.child.cmd.Process.Pid)
	for _, ns := range []string{"user", "net", "pid", "ipc"} {
		parent, err := os.Readlink("/proc/self/ns/" + ns)
		must(t, err)
		child, err := os.Readlink("/proc/" + pid + "/ns/" + ns)
		must(t, err)
		if parent == child {
			t.Fatalf("shared %s namespace", ns)
		}
	}
	must(t, p.Stop(t.Context(), request()))
}
