package moduleipc

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/rpc"
)

// The service manager must provision a dedicated account. Never change
// identities in the host or infer the expected identity from the package.
func matchesAccount(uid, gid uint32) bool {
	ru, eu, su := unix.Getresuid()
	rg, eg, sg := unix.Getresgid()
	if uid == 0 || gid == 0 || ru != int(uid) || ru != eu || ru != su || rg != int(gid) || rg != eg || rg != sg {
		return false
	}
	groups, err := unix.Getgroups()
	if err != nil {
		return false
	}
	for _, group := range groups {
		if group != rg {
			return false
		}
	}
	return true
}

func landlockABI() (uintptr, error) {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0, errno
	}
	return abi, nil
}

// CheckFilesystem allows the host to reject a missing prerequisite before
// reserving a restart. The launcher independently enforces the restriction.
func (i Isolation) CheckFilesystem() error {
	if !i.RequireFilesystem {
		if i.FilesystemUID != 0 || i.FilesystemGID != 0 || i.PermanentName != "" {
			return rpc.Denied
		}
		return nil
	}
	if !matchesAccount(i.FilesystemUID, i.FilesystemGID) {
		return rpc.Denied
	}
	if i.PermanentName != "" && !i.checkLocalAccount() {
		return rpc.Denied
	}
	if abi, err := landlockABI(); err != nil || abi < 3 {
		return rpc.Denied
	}
	return nil
}

// Called on the locked launcher thread after NoNewPrivs, before exec. The
// empty ruleset grants no access to the paths it handles. Anonymous pipes
// and the already sealed memfd are sufficient for this static ELF. This
// does not hide metadata or replace network and process isolation.
func restrictFilesystem() bool {
	abi, err := landlockABI()
	if err != nil || abi < 3 {
		return false // ABI 3 is required to deny truncation.
	}
	mask := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE)
	if abi >= 5 {
		mask |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	// The initial 8-byte ruleset ABI contains only handled_access_fs.
	// x/sys exposes syscall numbers but no typed Landlock wrappers.
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&mask)), 8, 0)
	runtime.KeepAlive(&mask)
	if errno != 0 {
		return false
	}
	defer unix.Close(int(fd))
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0)
	return errno == 0
}
