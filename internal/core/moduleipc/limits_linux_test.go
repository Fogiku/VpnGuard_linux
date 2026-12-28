package moduleipc

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/rpc"
)

// A failed RPC alone could be a bad executable, an unrelated permission
// failure or a protocol mismatch. Require unique kernel counter evidence.
func eventCounter(events, key string) (uint64, bool) {
	var count uint64
	found := false
	for line := range strings.SplitSeq(events, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != key {
			continue
		}
		if len(fields) != 2 || found {
			return 0, false
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, false
		}
		count, found = n, true
	}
	return count, found
}

func TestPidsDenialEvidence(t *testing.T) {
	if count, ok := eventCounter("other 4\nmax 3\n", "max"); !ok || count != 3 {
		t.Fatal("missing denial counter")
	}
	for _, data := range []string{"", "max", "maximum 4", "max -1", "max 1\nmax 2", "max 4 5"} {
		if _, ok := eventCounter(data, "max"); ok {
			t.Fatal("invalid denial evidence", data)
		}
	}
}

// Only the ephemeral systemd unit may request this exercise. Keep the
// harness outside the tested group, so even the induced refusal cannot
// prevent the harness from restoring the ceiling and reaping the child.
func TestDelegatedProbeLimits(t *testing.T) {
	unit := os.Getenv("VPNGUARD_LIMITS_UNIT")
	if unit == "" {
		t.Skip("requires the isolated probe limits service")
	}
	const prefix = "vpnguard-ci-limits-"
	token := strings.TrimSuffix(strings.TrimPrefix(unit, prefix), ".service")
	name := "vgprobe-" + token
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if unit != prefix+token+".service" || !probeLogin.MatchString(name) ||
		uid < 61184 || uid > 65519 || gid != uid || !matchesAccount(uid, gid) {
		t.Fatal("need the dedicated dynamic service identity")
	}
	installProbeAccount(t, name, uid, gid)
	group := delegateProbeGroup(t, unit)
	read := func(control string) string { return readProbeControl(t, group, control) }
	setTasks := func(limit string) {
		t.Helper()
		must(t, os.WriteFile(filepath.Join(group.Name(), "pids.max"), []byte(limit), 0600))
		if read("pids.max") != limit {
			t.Fatal("unexpected task ceiling")
		}
	}
	counter := func(file, key string) uint64 {
		t.Helper()
		n, ok := eventCounter(read(file), key)
		if !ok {
			t.Fatal("missing counter", file, key)
		}
		return n
	}
	empty := func() {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for read("cgroup.procs") != "" || read("pids.current") != "0" || !strings.Contains(read("cgroup.events"), "populated 0") {
			if time.Now().After(deadline) {
				t.Fatal("probe group not empty after shutdown")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	fixture := signedProbe(t, os.Getenv("VPNGUARD_LANDLOCK_PROBE"), "1.0.9")
	isolation := Isolation{RequireCgroup: true, MaxTasks: 32, Cgroup: group, RequireFilesystem: true, FilesystemUID: uid, FilesystemGID: gid}
	newProcess := func() *Process {
		t.Helper()
		p, err := NewWithIsolation(fixture.installed, 10*time.Second, isolation)
		must(t, err)
		t.Cleanup(func() { must(t, p.Close()) })
		return p
	}
	resident, next := newProcess(), newProcess()
	ctx, call := t.Context(), request()
	_, err := resident.Start(ctx, call)
	must(t, err)
	pid := strconv.Itoa(resident.child.cmd.Process.Pid)
	if read("cgroup.procs") != pid || read("memory.max") != "67108864" || read("cpu.max") != "10000 100000" {
		t.Fatal("resident outside the expected limits")
	}

	// Linux permits lowering pids.max below the current task count. The
	// resident remains alive, but the next clone into this cgroup must
	// fail. One attempt suffices; no resource-consuming workload is needed.
	before := counter("pids.events", "max")
	setTasks("1")
	_, err = next.Start(ctx, call)
	setTasks("32")
	after := counter("pids.events", "max")
	if err != rpc.Unavailable || next.child != nil || after <= before || read("cgroup.procs") != pid {
		t.Fatalf("expected a single blocked launch without fallback: err=%v max=%d->%d", err, before, after)
	}
	_, err = resident.Health(ctx, call)
	must(t, err)
	must(t, resident.Stop(ctx, call))
	empty()
	_, err = next.Start(ctx, call)
	must(t, err)
	if read("cgroup.procs") != strconv.Itoa(next.child.cmd.Process.Pid) {
		t.Fatal("retry escaped the delegated group")
	}
	_, err = next.Health(ctx, call)
	must(t, err)
	must(t, next.Stop(ctx, call))
	empty()
	t.Logf("Landlock + cgroup v2: pids.events max %d -> %d, resident healthy, retry successful, group empty", before, after)

	// The only workload is a second sealed static test image in the empty
	// delegated child. Bound the attempt in the parent, disable swap here
	// only, and verify both controllers before inducing any pressure.
	must(t, os.WriteFile(filepath.Join(group.Name(), "memory.swap.max"), []byte("0"), 0600))
	if read("memory.swap.max") != "0" || read("memory.max") != "67108864" ||
		read("cpu.max") != "10000 100000" || read("pids.max") != "32" {
		t.Fatal("unexpected pressure limits")
	}
	load := signedProbe(t, os.Getenv("VPNGUARD_PRESSURE_PROBE"), "1.0.9")
	pressure, err := NewWithIsolation(load.installed, 10*time.Second, isolation)
	must(t, err)
	t.Cleanup(func() { must(t, pressure.Close()) })
	throttled := counter("cpu.stat", "nr_throttled")
	duration := counter("cpu.stat", "throttled_usec")
	kills := counter("memory.events.local", "oom_kill")
	oom := counter("memory.events.local", "oom")
	_, err = pressure.Start(ctx, call)
	if err != rpc.Unavailable || pressure.child != nil {
		t.Fatalf("expected kernel termination, got %v", err)
	}
	empty()
	throttledAfter := counter("cpu.stat", "nr_throttled")
	durationAfter := counter("cpu.stat", "throttled_usec")
	killsAfter := counter("memory.events.local", "oom_kill")
	oomAfter := counter("memory.events.local", "oom")
	if throttledAfter <= throttled || durationAfter <= duration || killsAfter != kills+1 || oomAfter <= oom {
		t.Fatalf("missing enforcement: throttled=%d->%d usec=%d->%d oom=%d->%d kills=%d->%d",
			throttled, throttledAfter, duration, durationAfter, oom, oomAfter, kills, killsAfter)
	}
	_, err = next.Start(ctx, call)
	must(t, err)
	_, err = next.Health(ctx, call)
	must(t, err)
	must(t, next.Stop(ctx, call))
	empty()
	t.Logf("cgroup pressure: nr_throttled %d -> %d, throttled_usec %d -> %d, oom_kill %d -> %d, healthy retry", throttled, throttledAfter, duration, durationAfter, kills, killsAfter)

	// A refused namespace clone/exec is only acceptable if the exact same
	// launch policy fails closed. Filesystem and cgroup checks above are
	// mandatory regardless of namespace availability.
	checkStrictNamespaces(t, newProcess())
	empty()
}
