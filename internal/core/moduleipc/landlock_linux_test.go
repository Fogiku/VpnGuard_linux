package moduleipc

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"vpnguard/contracts/rpc"
)

func TestStrictFilesystem(t *testing.T) {
	binary := os.Getenv("VPNGUARD_LANDLOCK_PROBE")
	if binary == "" {
		binary = filepath.Join(t.TempDir(), "filesystem")
		cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", binary, "./testdata/filesystem")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building probe: %v %s", err, out)
		}
	}
	p := signedProbe(t, binary, "1.0.9")
	// The same signed bytes must observe a readable control file without
	// Landlock. A broken launcher or wrong fixture must never pass the test.
	run := func(cmd *exec.Cmd, code int) {
		t.Helper()
		var status *exec.ExitError
		if err := cmd.Run(); !errors.As(err, &status) || status.ExitCode() != code {
			t.Fatalf("expected exit %d, got %v", code, err)
		}
	}
	control, err := p.command()
	must(t, err)
	run(control, 41)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	strict := Isolation{RequireFilesystem: true, FilesystemUID: uid, FilesystemGID: gid}
	for _, invalid := range []Isolation{
		{RequireFilesystem: true},
		{FilesystemUID: uid, FilesystemGID: gid},
		{RequireFilesystem: true, FilesystemUID: uid + 1, FilesystemGID: gid},
		{RequireFilesystem: true, FilesystemUID: uid, FilesystemGID: gid + 1},
	} {
		if got, err := NewWithIsolation(p.installed, time.Second, invalid); got != nil || err != rpc.Denied {
			t.Fatal("invalid account accepted", invalid, err)
		}
	}
	// Check the launcher independently of the parent-side preflight.
	launch := func(id uint32) *exec.Cmd {
		t.Helper()
		cmd, err := p.command()
		must(t, err)
		cmd.Args[4] = strconv.FormatUint(uint64(id), 10)
		cmd.Args[5] = strconv.FormatUint(uint64(gid), 10)
		return cmd
	}
	run(launch(uid+1), 126)
	abi, abiErr := landlockABI()
	confined, err := NewWithIsolation(p.installed, 5*time.Second, strict)
	if !matchesAccount(uid, gid) || abiErr != nil || abi < 3 {
		if confined != nil || err != rpc.Denied {
			t.Fatalf("missing prerequisite accepted: %v", err)
		}
		run(launch(uid), 126)
		if os.Getenv("VPNGUARD_REQUIRE_LANDLOCK") == "1" {
			t.Fatalf("need a dedicated account and Landlock ABI >= 3, got uid=%d gid=%d abi=%d err=%v", uid, gid, abi, abiErr)
		}
		t.Logf("verified refusal without fallback: dedicated account=%t Landlock ABI=%d err=%v", matchesAccount(uid, gid), abi, abiErr)
		return
	}
	must(t, err)
	defer confined.Close()
	ctx, r := t.Context(), request()
	_, err = confined.Start(ctx, r)
	must(t, err)
	_, err = confined.Health(ctx, r)
	must(t, err)
	must(t, confined.Stop(ctx, r))
	t.Logf("Landlock ABI=%d uid=%d gid=%d: denied read, directory open and file creation after exec", abi, uid, gid)
}
