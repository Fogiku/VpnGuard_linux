package moduleipc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpnguard/contracts/rpc"
)

// Exercise the kernel-file reader independently of the cgroup filesystem
// admission check so ordinary CI can cover malformed and conflicting state.
func TestExclusiveSlotState(t *testing.T) {
	dir := t.TempDir()
	group, err := os.Open(dir)
	must(t, err)
	defer group.Close()
	fd := int(group.Fd())
	write := func(name, value string) {
		t.Helper()
		must(t, os.WriteFile(filepath.Join(dir, name), []byte(value), 0600))
	}
	base := map[string]string{"cgroup.events": "populated 0\nfrozen 0\n", "cgroup.freeze": "0\n", "cgroup.stat": "nr_descendants 0\n" + strings.Repeat("extra 1\n", 32), "cgroup.procs": ""}
	for k, v := range base {
		write(k, v)
	}
	if !slotGroup(fd, 0) || slotGroup(fd, 42) {
		t.Fatal("empty leaf incorrectly classified")
	}
	if err := (Isolation{Cgroup: group, MaxTasks: 32}).CheckSlot(); err != rpc.Denied {
		t.Fatal("regular directory admitted", err)
	}
	for _, test := range []struct{ name, value string }{
		{"cgroup.events", "populated 0"},
		{"cgroup.events", "populated 0\npopulated 0\nfrozen 0"},
		{"cgroup.events", "populated 1\nfrozen 0"},
		{"cgroup.events", "populated 0\nfrozen 1"},
		{"cgroup.freeze", "1"},
		{"cgroup.stat", "nr_descendants 1"},
		{"cgroup.stat", "nr_descendants 0\n" + strings.Repeat("extra 1\n", 512)},
		{"cgroup.stat", "nr_descendants ?"},
	} {
		write(test.name, test.value)
		if slotGroup(fd, 0) {
			t.Fatalf("invalid %s accepted", test.name)
		}
		write(test.name, base[test.name])
	}
	write("cgroup.events", "frozen 0\npopulated 1\n")
	for _, procs := range []string{"", "42\n43", "43\n42", "142", "42\n42", "42\n"} {
		write("cgroup.procs", procs)
		if slotGroup(fd, 0) || slotGroup(fd, 42) != (procs == "42\n") {
			t.Fatalf("unexpected membership for %q", procs)
		}
	}
	write("cgroup.freeze", "1")
	if slotGroup(fd, 42) {
		t.Fatal("accepted pending freeze")
	}
}
