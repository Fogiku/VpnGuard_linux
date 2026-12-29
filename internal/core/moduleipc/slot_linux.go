package moduleipc

import (
	"strconv"
	"strings"
	"time"

	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/moduleloader"
)

// CheckSlot rejects a reused or frozen cgroup before the host reserves a
// restart. A cgroup is optional for the local pilot. A supplied one belongs
// to precisely one managed installation, including after host recovery.
func (i Isolation) CheckSlot() error {
	if i.CheckTasks() != nil || i.Cgroup != nil && !slotGroup(int(i.Cgroup.Fd()), 0) {
		return rpc.Denied
	}
	return nil
}

// NewForSlot adds the managed host's exclusive cgroup requirement. Raw
// NewWithIsolation callers can still use a shared group for limit tests.
func NewForSlot(installed *moduleloader.Installed, timeout time.Duration, isolation Isolation) (*Process, error) {
	p, err := NewWithIsolation(installed, timeout, isolation)
	if err != nil {
		return nil, err
	}
	if isolation.Cgroup != nil {
		if !slotGroup(int(isolation.Cgroup.Fd()), 0) {
			return nil, rpc.Denied
		}
		p.exclusive = true
	}
	return p, nil
}

// pid == 0 requests an empty leaf. cgroup.events covers tasks invisible
// in the caller's PID namespace. Never signal unrelated tasks to make
// room. The host must keep delegation private between these checks.
func slotGroup(fd int, pid int) bool {
	events := controller(fd, "cgroup.events")
	populated, ok := eventCounter(events, "populated")
	frozen, known := eventCounter(events, "frozen")
	if !ok || !known || frozen != 0 || controller(fd, "cgroup.freeze") != "0" {
		return false
	}
	// cgroup.stat includes per-controller statistics on newer kernels.
	descendants, ok := eventCounter(readControl(fd, "cgroup.stat", 4096), "nr_descendants")
	if !ok || descendants != 0 {
		return false
	}
	if pid == 0 {
		return populated == 0
	}
	return populated == 1 && controller(fd, "cgroup.procs") == strconv.Itoa(pid)
}

// A missing, duplicated or malformed kernel counter is never zero.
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
