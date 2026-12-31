package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoreDebugReasons(t *testing.T) {
	now := time.Unix(100, 0)
	check := func(want string) {
		t.Helper()
		live, got := inspectCore(now)
		if got != want || (live != nil) != (want == "online") {
			t.Fatalf("want %s, got %s, live=%v", want, got, live != nil)
		}
	}
	t.Setenv("VPNGUARD_OBSERVATION_DIR", "")
	check("not_configured")
	t.Setenv("VPNGUARD_OBSERVATION_DIR", "relative")
	check("invalid_directory")
	dir := filepath.Join(t.TempDir(), "private")
	t.Setenv("VPNGUARD_OBSERVATION_DIR", dir)
	check("directory_missing")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	check("snapshot_missing")
	path := filepath.Join(dir, "latest.json")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("{")
	check("invalid_snapshot")
	write(strings.Repeat("X", 65537))
	check("oversized")
	for _, s := range []string{"offline", "listening", "revoked", "SECRET", "online"} {
		write(fmt.Sprintf(`{"State":%q}`, s))
		check(map[string]string{"SECRET": "invalid_state", "online": "missing_live", "offline": "offline", "listening": "listening", "revoked": "revoked"}[s])
	}
	for _, v := range []struct {
		at, n, q int
		want     string
	}{{84999, 2, 1, "stale"}, {85000, 2, 1, "online"}, {100001, 2, 1, "future"}, {100000, 1, 2, "invalid_queue"}, {100000, 65, 2, "invalid_queue"}, {100000, 4, 0, "online"}} {
		write(fmt.Sprintf(`{"State":"online","Live":{"AtMS":%d,"Rights":{"QueueLimit":%d,"Queued":%d}}}`, v.at, v.n, v.q))
		check(v.want)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	check("unsafe_snapshot")
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	check("unsafe_directory")
}

func TestCoreDebugAllowlist(t *testing.T) {
	units := coreUnits("Id=vpnguard-core.service\nLoadState=loaded\nActiveState=failed\nNRestarts=3\nExecMainStatus=2\nEnvironment=SECRET\n\nId=SECRET.service\nActiveState=active\n\nId=vpnguard-controller.service\nLoadState=SECRET\nActiveState=SECRET\nNRestarts=-1")
	u := units["vpnguard-core"]
	if len(units) != 2 || u.Load != "loaded" || u.State != "failed" || u.Restarts == nil || *u.Restarts != 3 || u.ExitStatus == nil || *u.ExitStatus != 2 || units["vpnguard-controller"].Restarts != nil {
		t.Fatal(units)
	}
	logs := coreJournal(`{"_SYSTEMD_UNIT":"vpnguard-core.service","PRIORITY":"3","MESSAGE":"SECRET"}
{"_SYSTEMD_UNIT":"vpnguard-core.service","PRIORITY":"4"}
{"_SYSTEMD_UNIT":"SECRET.service","PRIORITY":"3"}`)
	if len(logs) != 1 || logs["vpnguard-core"] != (coreLogCount{Warnings: 1, Errors: 1}) || coreJournal("broken") != nil {
		t.Fatal(logs)
	}
	dir := t.TempDir()
	for i, program := range []string{"vpnguard-core", "vpnguard-core (deleted)", "vpnguard-core-pilot", "vpnguard-core-SECRET", "SECRET"} {
		pid := filepath.Join(dir, fmt.Sprint(i+1))
		if err := os.Mkdir(pid, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/SECRET/"+program, filepath.Join(pid, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	counts, scan := coreProcessCounts(t.Context(), dir)
	if scan != "complete" || counts["vpnguard-core"] != 2 || counts["vpnguard-core-pilot"] != 1 {
		t.Fatal(scan, counts)
	}
	b, e := json.Marshal([]any{units, logs, counts})
	if e != nil || strings.Contains(string(b), "SECRET") {
		t.Fatal("unfiltered output")
	}
	if _, err := supportRead(t.Context(), "core-debug"); err == nil {
		t.Fatal("read-only access")
	}
}
