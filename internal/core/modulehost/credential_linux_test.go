package modulehost

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"vpnguard/contracts/rpc"
)

func TestProbeCredentialAdmission(t *testing.T) {
	dir, d, p, call := testIntent(t)
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(t, CommitDesired(dir, 0, d))
	s, err := NewTrustSupervisor(1, nil)
	must(t, err)
	defer s.Close()
	for _, fault := range []string{"pin", "profile", "changed", "truncated", "long", "hardlink", "symlink", "directory", "mode", "nested", "missing"} {
		t.Run(fault, func(t *testing.T) {
			base := t.TempDir()
			if fault == "nested" {
				base = filepath.Join(dir, "nested")
				must(t, os.Mkdir(base, 0700))
			}
			must(t, os.Chmod(base, 0700))
			c, err := InstallCredential(base, d.Profile)
			must(t, err)
			if _, err := InstallCredential(base, d.Profile); !errors.Is(err, rpc.Denied) {
				t.Fatal("credential overwritten")
			}
			path := filepath.Join(base, credentialFile)
			key, err := os.ReadFile(path)
			must(t, err)
			if len(key) != 32 || bytes.Equal(key, c.SHA256[:]) || c.check(dir, d.Profile) != nil && fault != "nested" {
				t.Fatal("bad credential installation")
			}
			switch fault {
			case "pin":
				c.SHA256[0]++
			case "profile":
				c.SHA256 = fingerprint("guest", key)
			case "changed":
				key[0]++
				must(t, os.WriteFile(path, key, 0600))
			case "truncated":
				must(t, os.Truncate(path, 31))
			case "long":
				must(t, os.Truncate(path, 33))
			case "hardlink":
				must(t, os.Link(path, path+".copy"))
			case "symlink":
				must(t, os.Rename(path, path+".copy"))
				must(t, os.Symlink(path+".copy", path))
			case "directory":
				must(t, os.Chmod(base, 0750))
			case "mode":
				must(t, os.Chmod(path, 0644))
			case "missing":
				must(t, os.Remove(path))
			}
			cfg := ServiceConfig{Directory: dir, Profile: d.Profile, Supervisor: s, Policy: p, Call: call, Allow: permitProbe, Credential: c}
			if _, err := NewService(cfg); err != rpc.Denied {
				t.Fatal("strict launch without isolation")
			}
			svc, err := NewPilotService(cfg)
			must(t, err)
			if err := svc.Start(t.Context()); err != rpc.Denied {
				t.Fatal("credential failure must be opaque")
			}
			must(t, svc.Close())
			must(t, svc.Close())
			if got := mustState(t, dir); got != (State{Desired: d}) {
				t.Fatal("credential failure changed restart budget")
			}
		})
	}
}

func TestPermanentNamePersistsAcrossDisable(t *testing.T) {
	dir, d, p, call := testIntent(t)
	state := State{Desired: d, Policy: p, PermanentName: "vgprobe-7", FilesystemUID: 938, FilesystemGID: 938}
	l, err := lockIntent(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(l.write(state), l.Close()); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		d.Generation++
		d.Enabled = enabled
		if err := CommitDesired(dir, d.Generation-1, d); err != nil {
			t.Fatal(err)
		}
		if got := mustState(t, dir); got.PermanentName != state.PermanentName || got.FilesystemUID != 938 || got.FilesystemGID != 938 {
			t.Fatal("lost permanent account")
		}
	}
	if _, err := Resume(t.Context(), dir, nil, d.Profile, p, permitProbe, call); !errors.Is(err, rpc.Denied) {
		t.Fatal("unbound resume")
	}
	state.FilesystemUID = 61184
	state.FilesystemGID = 61184
	if _, err := encodeState(state); err != ErrInvalidState {
		t.Fatal("dynamic identity persisted as permanent")
	}
}
