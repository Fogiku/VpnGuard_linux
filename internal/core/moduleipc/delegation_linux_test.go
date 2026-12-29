package moduleipc

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

// The CI harness runs as an unprivileged user in its own systemd service.
// Only create a disposable sibling of the harness in that delegated subtree.
// Never change the limits of the test process or any existing group.
func TestDelegatedProbe(t *testing.T) {
	unit := os.Getenv("VPNGUARD_CGROUP_UNIT")
	if unit == "" {
		t.Skip("requires a dedicated delegated systemd service")
	}
	f := delegateProbeGroup(t, unit)
	read := func(name string) string { return readProbeControl(t, f, name) }
	write := func(name, value string) { must(t, os.WriteFile(filepath.Join(f.Name(), name), []byte(value), 0600)) }
	isolation := Isolation{Cgroup: f, RequireCgroup: true, MaxTasks: 32}
	fixture := probe(t, manifest.PolicyObserve)
	p, err := NewForSlot(fixture.installed, 10*time.Second, isolation)
	must(t, err)
	t.Cleanup(func() { p.Close() })
	// Simulate a replacement prepared while the group was still empty.
	replacement, err := NewForSlot(fixture.installed, 10*time.Second, isolation)
	must(t, err)
	t.Cleanup(func() { must(t, replacement.Close()) })
	ctx, r := t.Context(), request()
	_, err = p.Start(ctx, r)
	must(t, err)
	pid := strconv.Itoa(p.child.cmd.Process.Pid)
	if read("cgroup.procs") != pid || read("cpu.max") != "10000 100000" || read("memory.max") != "67108864" || read("pids.max") != "32" {
		t.Fatal("unexpected placement or ceilings")
	}
	if isolation.CheckSlot() != rpc.Denied {
		t.Fatal("occupied group passed admission")
	}
	if other, err := NewForSlot(fixture.installed, 10*time.Second, isolation); err != rpc.Denied || other != nil {
		t.Fatal("occupied group passed preparation", err)
	}
	if _, err := replacement.Start(ctx, r); err != rpc.Unavailable || replacement.child != nil || read("cgroup.procs") != pid {
		t.Fatal("launched a concurrent replacement or displaced the resident", err)
	}
	_, err = p.Health(ctx, r)
	must(t, err)
	must(t, p.Stop(ctx, r))
	if read("cgroup.procs") != "" {
		t.Fatal("probe still running")
	}
	must(t, isolation.CheckSlot())
	_, err = replacement.Start(ctx, r)
	must(t, err)
	must(t, replacement.Stop(ctx, r))
	// A finite increase also invalidates the process. Do not send an
	// acknowledgement after losing the task ceiling.
	r.Generation++
	_, err = p.Start(ctx, r)
	must(t, err)
	checkTaskLossDuringDelivery(t, p, func() { write("pids.max", "33") })
	if read("cgroup.procs") != "" {
		t.Fatal("event receiver still running")
	}
	write("pids.max", "32")
	// The borrowed descriptor must be revalidated for every subsequent launch.
	write("cpu.max", "max 100000")
	r.Generation++
	if _, err = p.Start(ctx, r); err != rpc.Unavailable || p.child != nil || read("cgroup.procs") != "" {
		t.Fatalf("weakened limits accepted: %v", err)
	}
}

func delegateProbeGroup(t *testing.T, unit string) *os.File {
	t.Helper()
	if os.Geteuid() == 0 || !strings.HasPrefix(unit, "vpnguard-ci-") || !strings.HasSuffix(unit, ".service") || filepath.Base(unit) != unit {
		t.Fatal("invalid delegation")
	}
	membership, err := os.ReadFile("/proc/self/cgroup")
	must(t, err)
	want := "/system.slice/" + unit + "/harness"
	if strings.TrimSpace(string(membership)) != "0::"+want {
		t.Fatalf("expected dedicated test service %s, got %q", want, membership)
	}
	parent := filepath.Join("/sys/fs/cgroup/system.slice", unit)
	must(t, os.WriteFile(filepath.Join(parent, "cgroup.subtree_control"), []byte("+cpu +memory +pids"), 0600))
	group := filepath.Join(parent, "probe")
	must(t, os.Mkdir(group, 0700))
	t.Cleanup(func() { must(t, os.Remove(group)) })
	write := func(name, value string) { must(t, os.WriteFile(filepath.Join(group, name), []byte(value), 0600)) }
	write("cpu.max", "10000 100000")
	write("memory.max", "67108864")
	write("pids.max", "32")
	f, err := os.Open(group)
	must(t, err)
	t.Cleanup(func() { f.Close() })
	return f
}

func readProbeControl(t *testing.T, dir *os.File, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir.Name(), name))
	must(t, err)
	return strings.TrimSpace(string(data))
}

// An independent check of kernel policy for the disposable CI service.
// Always require a working control process with the same account, Landlock,
// limits and sealed test image before classifying a namespace rejection.
func TestCombinedPreflight(t *testing.T) {
	unit := os.Getenv("VPNGUARD_COMBINED_UNIT")
	if unit == "" {
		t.Skip("requires check_probe_combined.sh")
	}
	group := delegateProbeGroup(t, unit)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	base := Isolation{RequireFilesystem: true, FilesystemUID: uid, FilesystemGID: gid,
		PermanentName: os.Getenv("VPNGUARD_COMBINED_ACCOUNT"), RequireCgroup: true, MaxTasks: 32, Cgroup: group}
	if !ValidPermanentAccount(base.PermanentName, uid, gid) {
		t.Fatal("not the pinned service account")
	}
	p := signedProbe(t, os.Getenv("VPNGUARD_LANDLOCK_PROBE"), "1.0.9")
	p.isolation = base
	_, err := p.Start(t.Context(), request())
	must(t, err)
	must(t, p.Stop(t.Context(), request()))
	// The separate strict Service is never started with this weaker policy.
	checkStrictNamespaces(t, p)
	if readProbeControl(t, group, "cgroup.procs") != "" {
		t.Fatal("leaked process")
	}
}
