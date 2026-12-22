package moduleipc

import (
	"fmt"
	"regexp"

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
