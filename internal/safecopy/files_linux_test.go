package safecopy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestEncryptedRoundTrip(t *testing.T) {
	base := t.TempDir()
	input := map[string]string{"data/config.json": `{"web.token":"sensitive","modules.wg":"false"}`, "data/routes.json": "{}", "data/wg.json": "{}", "etc/wireguard/wg0.conf": "private-key", "etc/vpnguard/olcrtc-peers/client.yaml": "key", "etc/systemd/system/vpnguard.service.d/example.conf": "[Service]"}
	for name, b := range input {
		p := filepath.Join(base, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "data", "logs"), []byte("discard"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Capture(t.Context(), filepath.Join(base, "data"), base, "1")
	if err != nil || len(s.Files) != len(input) {
		t.Fatal(err, len(s.Files))
	}
	password := []byte("synthetic backup secret")
	if _, err = s.Encrypt([]byte("short")); !errors.Is(err, ErrPassword) {
		t.Fatal(err)
	}
	b, err := s.Encrypt(password)
	if err != nil || bytes.Contains(b, []byte("private-key")) || bytes.Contains(b, []byte("config.json")) {
		t.Fatal("unprotected copy", err)
	}
	again, err := s.Encrypt(password)
	if err != nil || bytes.Equal(b, again) {
		t.Fatal("salt or nonce reuse")
	}
	for _, tc := range []struct {
		raw, pass []byte
		version   string
	}{
		{b, []byte("a wrong backup password"), "1"}, {b, password, "2"}, {b[:18], password, "1"}, {b[:len(b)-1], password, "1"},
	} {
		if _, err = Decrypt(bytes.NewReader(tc.raw), tc.pass, tc.version); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid copy accepted")
		}
	}
	again[len(again)-1] ^= 1
	if _, err = Decrypt(bytes.NewReader(again), password, "1"); !errors.Is(err, ErrInvalid) {
		t.Fatal("tampering accepted")
	}
	restored, err := Decrypt(bytes.NewReader(b), password, "1")
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "clean")
	if err = restored.Restore(target); err != nil {
		t.Fatal(err)
	}
	if err = restored.Restore(target); err == nil {
		t.Fatal("existing directory replaced")
	}
	for name, want := range input {
		dst := filepath.Join(target, name)
		b, err := os.ReadFile(dst)
		if err != nil || string(b) != want {
			t.Fatal(err)
		}
		st, err := os.Stat(dst)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("unsafe permissions")
		}
	}
}

func TestRefuseUnexpectedFilesAndIncompleteState(t *testing.T) {
	for _, name := range []string{"../config.json", "data/../config.json", "data/../../etc/shadow", "etc/wireguard/../bad.conf", "/etc/netplan/a.yaml", "data/route-guard.py", "data/release-pending.json", "data//config.json", "etc/wireguard/.hidden.conf"} {
		s := Snapshot{"1", time.Now(), map[string][]byte{"data/config.json": []byte("{}"), name: []byte("{}")}}
		if s.valid("1") {
			t.Fatal(name)
		}
	}
	for _, kind := range []string{"pending", "symlink", "fifo", "oversized", "broken", "hardlink", "linkedDir"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			put := func(e error) {
				if e != nil {
					t.Fatal(e)
				}
			}
			put(os.WriteFile(filepath.Join(base, "config.json"), []byte("{}"), 0600))
			file := filepath.Join(base, "routes.json")
			switch kind {
			case "pending":
				put(os.WriteFile(filepath.Join(base, "wg-pending.json"), nil, 0600))
			case "symlink":
				put(os.Symlink("config.json", file))
			case "hardlink":
				put(os.Link(filepath.Join(base, "config.json"), file))
			case "fifo":
				put(unix.Mkfifo(file, 0600))
			case "oversized":
				put(os.WriteFile(file, nil, 0600))
				put(os.Truncate(file, maxBytes+1))
			case "broken":
				put(os.WriteFile(file, []byte("{"), 0600))
			case "linkedDir":
				put(os.Symlink(base, filepath.Join(base, "etc")))
			}
			if _, err := Capture(t.Context(), base, base, "1"); err == nil {
				t.Fatal("unsafe input accepted")
			}
		})
	}
}
