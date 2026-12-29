//go:build walguest

package store

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

// Built only for the diskless initramfs. Never allocate on a host path.
func TestGuestWAL(t *testing.T) {
	args, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(args)), "rdinit=/init -- vg-wal-guest") ||
		os.Getppid() != 1 || os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 {
		t.Fatal("requires the isolated WAL guest")
	}
	var root syscall.Stat_t
	if err = syscall.Stat("/", &root); err != nil {
		t.Fatal(err)
	}
	requireEmptyVolume(t, uint64(root.Dev))
	exerciseTmpfsENOSPC(t)
}
