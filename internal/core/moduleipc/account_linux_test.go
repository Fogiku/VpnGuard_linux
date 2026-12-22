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
			isolation := Isolation{PermanentName: name, FilesystemUID: uid, FilesystemGID: gid}
			if string(data) != want || !isolation.matchesDatabase(file, string(data)) {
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

func TestPermanentAccountBinding(t *testing.T) {
	i := Isolation{RequireFilesystem: true, FilesystemUID: 938, FilesystemGID: 938, PermanentName: "vgprobe-7"}
	if !ValidPermanentAccount(i.PermanentName, 938, 938) || ValidPermanentAccount("vgprobe-7", 61184, 61184) ||
		ValidPermanentAccount("vgprobe-7", 938, 939) || ValidPermanentAccount("root", 938, 938) {
		t.Fatal("unsafe permanent account range")
	}
	if err := (Isolation{PermanentName: i.PermanentName}).CheckFilesystem(); err == nil {
		t.Fatal("named account without filesystem isolation")
	}
	user := "vgprobe-7:x:938:938:VpnGuard module:/nonexistent:/usr/sbin/nologin\n"
	group := "vgprobe-7:x:938:\n"
	if !i.matchesDatabase("passwd", "root:x:0:0:root:/root:/bin/sh\n"+user) ||
		!i.matchesDatabase("group", "root:x:0:\n"+group) {
		t.Fatal("rejected dedicated account")
	}
	for _, raw := range []string{
		"", user + user, user + "other:x:0938:12::/:/bin/false\n", user + "other:x:7:938::/:/bin/false\n",
		strings.Replace(user, "/usr/sbin/nologin", "/bin/sh", 1), user + "vgprobe-7:x:2:2::/:/bin/false\n",
	} {
		if i.matchesDatabase("passwd", raw) {
			t.Fatal("accepted aliased account or login shell")
		}
	}
	for _, raw := range []string{
		"", group + group, group + "other:x:938:\n", group + "sudo:x:27:alice,vgprobe-7\n", "vgprobe-7:x:938:other\n",
	} {
		if i.matchesDatabase("group", raw) {
			t.Fatal("accepted shared group")
		}
	}
}
