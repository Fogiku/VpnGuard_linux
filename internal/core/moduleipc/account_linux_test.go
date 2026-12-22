package moduleipc

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Stage the real sysusers configuration in a fresh private filesystem tree.
// Never supply an existing root to sysusers. The account must not inherit
// a login, password or supplementary access. Reinstall must be idempotent.
func installProbeAccount(t *testing.T, name string, uid, gid uint32) {
	t.Helper()
	if os.Geteuid() == 0 || !probeLogin.MatchString(name) || uid == 0 || gid == 0 {
		t.Fatal("invalid isolated account")
	}
	root := t.TempDir()
	conf := filepath.Join(root, "usr/lib/sysusers.d")
	must(t, os.MkdirAll(conf, 0700))
	must(t, os.Mkdir(filepath.Join(root, "etc"), 0700))
	record, err := ProbeAccount(name, uid, gid)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(conf, "vgprobe.conf"), record, 0600))
	for range 2 {
		cmd := exec.CommandContext(t.Context(), "/usr/bin/systemd-sysusers", "--root="+root)
		cmd.Env = []string{"LANG=C"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("private sysusers installation: %v %s", err, out)
		}
		for file, want := range map[string]string{
			"passwd": fmt.Sprintf("%s:x:%d:%d:VpnGuard module:/nonexistent:/usr/sbin/nologin\n", name, uid, gid),
			"group":  fmt.Sprintf("%s:x:%d:\n", name, gid),
		} {
			data, err := os.ReadFile(filepath.Join(root, "etc", file))
			must(t, err)
			if string(data) != want {
				t.Fatalf("unexpected private %s entry", file)
			}
		}
	}
	// Some versions create shadow with mode 000. The tree is private
	// to this test and contains only this newly provisioned identity.
	shadow := filepath.Join(root, "etc/shadow")
	must(t, os.Chmod(shadow, 0600))
	raw, err := os.ReadFile(shadow)
	must(t, err)
	if !strings.HasPrefix(string(raw), name+":!") {
		t.Fatal("login was not locked")
	}
	t.Logf("installed locked %s uid=%d gid=%d in an isolated root", name, uid, gid)
}

func TestIsolatedProbeAccount(t *testing.T) {
	if _, err := os.Stat("/usr/bin/systemd-sysusers"); err != nil || os.Geteuid() == 0 {
		t.Skip("requires unprivileged sysusers support")
	}
	installProbeAccount(t, "vgprobe-1", 938, 938)
}

func TestProbeAccountPolicy(t *testing.T) {
	for _, v := range []struct {
		name     string
		uid, gid uint32
	}{
		{"root", 938, 938}, {"vgprobe-0", 938, 938}, {"vgprobe-1\nu root 0", 938, 938}, {"vgprobe-1", 0, 0},
		{"vgprobe-1", 938, 0}, {"vgprobe-1", 938, 939}, {"vgprobe-1", 1000, 1000},
		{"vgprobe-1", 65534, 65534}, {"vgprobe-1", 65520, 65520},
	} {
		if raw, err := ProbeAccount(v.name, v.uid, v.gid); err == nil || len(raw) != 0 {
			t.Fatal(v)
		}
	}
	for _, id := range []uint32{100, 999, 61184, 65519} {
		if _, err := ProbeAccount("vgprobe-1", id, id); err != nil {
			t.Fatal(err)
		}
	}
}
