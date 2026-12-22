package moduleipc

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"vpnguard/contracts/rpc"
)

var probeLogin = regexp.MustCompile(`^vgprobe-[1-9][0-9]{0,9}$`)

// ProbeAccount returns a sysusers.d fragment for a dedicated, locked probe
// identity. The host must reserve a free UID/GID pair and verify the result
// after installation. Dynamic IDs are only valid for their service lifetime
// and must never be persisted as permanent system accounts.
func ProbeAccount(name string, uid, gid uint32) ([]byte, error) {
	if !probeLogin.MatchString(name) || uid != gid ||
		!((uid >= 100 && uid <= 999) || (uid >= 61184 && uid <= 65519)) {
		return nil, rpc.Denied
	}
	return []byte(fmt.Sprintf("g %s %d\nu %s %d:%d \"VpnGuard module\" /nonexistent /usr/sbin/nologin\n", name, gid, name, uid, gid)), nil
}

// ValidPermanentAccount excludes systemd's transient DynamicUser pool.
func ValidPermanentAccount(name string, uid, gid uint32) bool {
	return probeLogin.MatchString(name) && uid >= 100 && uid <= 999 && uid == gid
}

func (i Isolation) checkLocalAccount() bool {
	if !ValidPermanentAccount(i.PermanentName, i.FilesystemUID, i.FilesystemGID) {
		return false
	}
	for _, name := range []string{"passwd", "group"} {
		fd, err := syscall.Open("/etc/"+name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return false
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&(syscall.S_IFMT|0022) != syscall.S_IFREG {
			return false
		}
		const maxDB = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(f, maxDB+1))
		if err != nil || len(raw) > maxDB || !i.matchesDatabase(name, string(raw)) {
			return false
		}
	}
	return true
}

// Match the exact sysusers record, including the non-login shell. Refuse
// numeric aliases, shared groups and supplementary memberships. The installer
// must independently check the locked password in its private shadow database.
func (i Isolation) matchesDatabase(db, text string) bool {
	id := strconv.FormatUint(uint64(i.FilesystemUID), 10)
	want := i.PermanentName + ":x:" + id + ":"
	fields := 4
	if db == "passwd" {
		want += id + ":VpnGuard module:/nonexistent:/usr/sbin/nologin"
		fields = 7
	}
	found := false
	for line := range strings.SplitSeq(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == want {
			if found {
				return false
			}
			found = true
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != fields || f[0] == i.PermanentName {
			return false
		}
		n, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil || uint32(n) == i.FilesystemUID {
			return false
		}
		if db == "passwd" {
			gid, err := strconv.ParseUint(f[3], 10, 32)
			if err != nil || uint32(gid) == i.FilesystemGID {
				return false
			}
		} else {
			for member := range strings.SplitSeq(f[3], ",") {
				if member == i.PermanentName {
					return false
				}
			}
		}
	}
	return found
}
