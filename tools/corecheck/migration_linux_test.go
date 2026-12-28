package corecheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/safecopy"
)

// The legacy executable and pilot never share an installation or a working
// directory. Build from the same checkout using cached dependencies only.
func TestOfflineProfileMigration(t *testing.T) {
	if os.Getenv("VPNGUARD_MIGRATION_REHEARSAL") != "1" {
		t.Skip("set VPNGUARD_MIGRATION_REHEARSAL=1 to build both executables")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	build := func(name string, args ...string) string {
		t.Helper()
		dst := filepath.Join(dir, name)
		flags := []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", dst}
		cmd := exec.CommandContext(ctx, "go", append(flags, args...)...)
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v %s", name, err, out)
		}
		return dst
	}
	legacy := build("agent", ".")
	core := build("pilot", "-tags", "corepilot", "./cmd/vpnguard-core")
	password := rand.Text()
	fixture := safecopy.Snapshot{Version: "1.9.185", Captured: time.Now().UTC(), Files: map[string][]byte{
		"data/config.json": []byte(`{"modules.wg":"false","net.pinFlows":"true"}`),
		"data/routes.json": []byte(`{"profiles":[{"id":"private-home","name":"Home","rules":[{"id":"home-block","match":"198.51.100.0/24, tcp:8000-8099","exit":"block"},{"id":"home-last","exit":"direct","last":true}]},{"id":"private-office","name":"Office","rules":[{"id":"office-last","exit":"block","last":true}]}],"clients":{"10.123.0.5":"private-home","10.123.0.6":"private-office"}}`),
	}}
	raw, err := fixture.Encrypt([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "fixture.vgcopy")
	if err := os.WriteFile(archive, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"wrong-password-for-rehearsal", password} {
		cmd := exec.CommandContext(ctx, "python3", "-B", "plan_migration.py", "--agent", legacy, "--core", core, "--route-trial", archive)
		cmd.Stdin = bytes.NewBufferString(pw + "\n")
		out, err := cmd.CombinedOutput()
		for _, s := range []string{pw, password, "private-home", "private-office", "10.123.0.", "198.51.100.", "home-block", dir} {
			if bytes.Contains(out, []byte(s)) {
				t.Fatal("private detail in report")
			}
		}
		if pw != password {
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || bytes.Contains(out, []byte("verified_twice")) {
				t.Fatal("wrong password did not fail cleanly")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Profiles   int    `json:"profiles"`
			Clients    int    `json:"clients"`
			Cases      int    `json:"route_cases"`
			Recheck    string `json:"legacy_input_recheck"`
			Routes     string `json:"route_rehearsal"`
			Result     string `json:"profile_rehearsal"`
			Activation *bool  `json:"activation_allowed"`
		}
		if json.Unmarshal(out, &report) != nil || report.Result != "verified_twice" || report.Activation == nil || *report.Activation || report.Profiles != 2 || report.Clients != 2 || report.Cases != 104 || report.Recheck != "verified_on_second_copy" || report.Routes != "matched_supported_subset" {
			t.Fatal("invalid migration proof", report.Cases)
		}
	}
}
