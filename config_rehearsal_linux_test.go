package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpnguard/internal/safecopy"
)

// Start each command in a fresh process. Only these three offline CLI modes
// are used, and every data path belongs to this test.
func TestConfigCopyCLIRehearsal(t *testing.T) {
	if os.Getenv("VPNGUARD_COPY_REHEARSAL") == "1" {
		args := flag.Args()
		if len(args) == 0 || (args[0] != "--verify-copy" && args[0] != "--restore-copy" && args[0] != "--check-network-settings") {
			t.Fatal("expected an offline copy command")
		}
		os.Args = append([]string{os.Args[0]}, args...)
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		main()
		return
	}

	root := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	run := func(want int, input string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable, append([]string{"-test.run=^TestConfigCopyCLIRehearsal$", "--"}, args...)...)
		cmd.Dir = root
		cmd.Env = []string{"VPNGUARD_COPY_REHEARSAL=1"}
		cmd.Stdin = strings.NewReader(input + "\n")
		out, err := cmd.CombinedOutput()
		if bytes.Contains(out, []byte(password)) || bytes.Contains(out, []byte("fixture-private-value")) {
			t.Fatal("copy data in command output")
		}
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || ctx.Err() != nil {
			t.Fatalf("%s: expected exit %d, got %v (%s)", args[0], want, err, out)
		}
		if want == 0 && args[0] == "--check-network-settings" && !bytes.Contains(out, []byte("NETWORK_POLICY_OK")) {
			t.Fatal("missing network validation result")
		}
	}
	files := map[string][]byte{
		"data/config.json":                                []byte(`{"modules.wg":"false","net.pinFlows":"true"}`),
		"etc/vpnguard/web.env":                            []byte("EXAMPLE=fixture-private-value\n"),
		"etc/netplan/90-lab.yaml":                         []byte("network:\n  version: 2\n"),
		"etc/systemd/system/vpnguard.service.d/test.conf": []byte("[Service]\nNoNewPrivileges=true\n"),
	}
	archive := filepath.Join(root, "lab.vgcopy")
	snapshot := safecopy.Snapshot{Version: Version, Captured: time.Now().UTC(), Files: files}
	data, err := snapshot.Encrypt([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, data, 0600); err != nil {
		t.Fatal(err)
	}
	assertRestored := func(dir string) {
		t.Helper()
		for path, want := range files {
			for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
				info, err := os.Lstat(filepath.Join(dir, parent))
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
					t.Fatalf("incorrect restored directory mode for %s: %v", parent, err)
				}
				if parent == "." {
					break
				}
			}
			name := filepath.Join(dir, path)
			info, err := os.Lstat(name)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
				t.Fatalf("incorrect restored mode for %s: %v", path, err)
			}
			got, err := os.ReadFile(name)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("restored file differs: %s", path)
			}
		}
	}

	start := time.Now()
	run(0, password, "--verify-copy", archive)
	first := filepath.Join(root, "first")
	run(1, "wrong-synthetic-password", "--restore-copy", archive, "--restore-dir", first)
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatal("failed restore published a target")
	}
	run(0, password, "--restore-copy", archive, "--restore-dir", first)
	assertRestored(first)
	validate := func(dir string, code int) {
		t.Helper()
		run(code, "", "--check-network-settings", "--data", filepath.Join(dir, "data"))
	}
	validate(first, 0)
	validate(first, 0)
	// Model an invalid edit on the isolated copy. Existing data must never
	// be overwritten by restore. Recover into a different empty location.
	bad := []byte(`{"net.pinFlows":"invalid"}`)
	config := filepath.Join(first, "data/config.json")
	if err := os.WriteFile(config, bad, 0600); err != nil {
		t.Fatal(err)
	}
	validate(first, 2)
	run(1, password, "--restore-copy", archive, "--restore-dir", first)
	if got, err := os.ReadFile(config); err != nil || !bytes.Equal(got, bad) {
		t.Fatal("restore changed an occupied destination")
	}
	second := filepath.Join(root, "second")
	run(0, password, "--restore-copy", archive, "--restore-dir", second)
	assertRestored(second)
	validate(second, 0)
	t.Logf("synthetic CLI rehearsal: %d files, two restores, repeated validation and invalid edit, total %s", len(files), time.Since(start))
}
