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

// Count only the kernel's pids.max denials. A failed RPC alone could be a
// bad executable, an unrelated permission failure or a protocol mismatch.
func pidsDenials(events string) (uint64, bool) {
	var count uint64
	found := false
	for line := range strings.SplitSeq(events, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "max" {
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
	if count, ok := pidsDenials("other 4\nmax 3\n"); !ok || count != 3 {
		t.Fatal("missing denial counter")
	}
	for _, data := range []string{"", "max", "maximum 4", "max -1", "max 1\nmax 2", "max 4 5"} {
		if _, ok := pidsDenials(data); ok {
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
	denials := func() uint64 {
		t.Helper()
		n, ok := pidsDenials(read("pids.events"))
		if !ok {
			t.Fatal("missing pids.events:max")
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
	isolation := Isolation{RequireCgroup: true, Cgroup: group, RequireFilesystem: true, FilesystemUID: uid, FilesystemGID: gid}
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
	before := denials()
	setTasks("1")
	_, err = next.Start(ctx, call)
	setTasks("32")
	after := denials()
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

	// A refused namespace clone/exec is only acceptable if the exact same
	// launch policy fails closed. Filesystem and cgroup checks above are
	// mandatory regardless of namespace availability.
	checkStrictNamespaces(t, newProcess())
	empty()
}
