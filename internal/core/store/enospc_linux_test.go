package store

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The path and allocation ceiling are fixed. Never take a path from the
// caller, use the system temporary directory or fall back to another volume.
const (
	scratchMount = "/mnt"
	scratchBytes = 16 << 20
)

func TestWALTmpfsENOSPC(t *testing.T) {
	if os.Getenv("VPNGUARD_STORAGE_ENOSPC") == "" {
		t.Skip("requires tools/corecheck/check_storage_enospc.sh on a disposable CI runner")
	}
	requireDisposableTmpfs(t)
	exerciseTmpfsENOSPC(t)
}

func exerciseTmpfsENOSPC(t *testing.T) {
	t.Helper()
	exerciseFailedWAL(t, scratchMount, func() func() {
		f, err := os.OpenFile(filepath.Join(scratchMount, "pressure"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		free, err := availableBytes(f.Name())
		if err != nil || free <= interruptedWALBytes || free > scratchBytes {
			t.Fatal(free, err)
		}
		// Reserve all but one page. The 32-byte WAL header and 24-byte
		// frame header fit, but the following 4096-byte page cannot finish.
		reserved := free - interruptedWALBytes
		if err := syscall.Fallocate(int(f.Fd()), 0, 0, reserved); err != nil {
			t.Fatal(err)
		}
		if free, err := availableBytes(f.Name()); err != nil || free != interruptedWALBytes {
			t.Fatal(free, err)
		}
		return func() {
			// SQLite can report only IOERR_WRITE. Confirm the kernel errno on
			// the same volume before releasing space, without touching the WAL.
			if n, err := f.WriteAt([]byte{1}, reserved); n != 0 || !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("expected ENOSPC, wrote %d bytes: %v", n, err)
			}
			t.Logf("kernel ENOSPC on %d-byte private tmpfs", scratchBytes)
			if err := f.Truncate(0); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func requireDisposableTmpfs(t *testing.T) {
	t.Helper()
	unit := os.Getenv("VPNGUARD_STORAGE_UNIT")
	if os.Getenv("VPNGUARD_STORAGE_ENOSPC") != "1" || os.Getuid() == 0 || os.Geteuid() == 0 ||
		!strings.HasPrefix(unit, "vpnguard-storage-") || !strings.HasSuffix(unit, ".service") || filepath.Base(unit) != unit {
		t.Fatal("requires an unprivileged transient storage test service")
	}
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || strings.TrimSpace(string(membership)) != "0::/system.slice/"+unit {
		t.Fatal("wrong test service", err)
	}
	parent := os.Getenv("VPNGUARD_STORAGE_PARENT_NS")
	if ns, err := os.Readlink("/proc/self/ns/mnt"); err != nil || !strings.HasPrefix(parent, "mnt:[") || ns == parent {
		t.Fatal("expected a private mount namespace", err)
	}
	parentDev, err := strconv.ParseUint(os.Getenv("VPNGUARD_STORAGE_PARENT_DEV"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	requireEmptyVolume(t, parentDev)
}

func requireEmptyVolume(t *testing.T, parentDev uint64) {
	t.Helper()
	info, err := os.Lstat(scratchMount)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatal("unsafe scratch directory", info, err)
	}
	if parentDev == uint64(info.Sys().(*syscall.Stat_t).Dev) {
		t.Fatal("scratch mount must not use the host device", err)
	}
	const tmpfsMagic = 0x01021994
	var fs syscall.Statfs_t
	if err := syscall.Statfs(scratchMount, &fs); err != nil || fs.Type != tmpfsMagic || fs.Bsize != interruptedWALBytes ||
		fs.Blocks != scratchBytes/interruptedWALBytes || fs.Bavail != fs.Blocks {
		t.Fatal("expected a fresh 16 MiB tmpfs", fs, err)
	}
	if entries, err := os.ReadDir(scratchMount); err != nil || len(entries) != 0 {
		t.Fatal("scratch volume not empty", err)
	}
}
