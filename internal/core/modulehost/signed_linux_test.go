package modulehost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

func trustJSON(t *testing.T, doc any) []byte {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func trustDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func putTrustFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	tmp := filepath.Join(dir, ".new")
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func TestSignedTrustVerification(t *testing.T) {
	root, authority, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := TrustPolicy{TrustFormat, "lab", 5, map[string]manifest.Key{"local": {Public: pub}}}
	raw := trustJSON(t, doc)
	sign := func(body []byte) []byte {
		return append(ed25519.Sign(authority, body), body...)
	}
	valid := sign(raw)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"missing-signature", raw},
		{"truncated", valid[:62]},
		{"different-root", append(ed25519.Sign(other, raw), raw...)},
		{"unknown-field", sign(bytes.Replace(raw, []byte(`"Keys":`), []byte(`"Extra":1,"Keys":`), 1))},
		{"duplicate", sign(bytes.Replace(raw, []byte(`"Revision":5`), []byte(`"Revision":4,"Revision":5`), 1))},
		{"wrong-domain", sign(bytes.Replace(raw, []byte("lab"), []byte("guest"), 1))},
		{"wrong-revision", sign(bytes.Replace(raw, []byte(`"Revision":5`), []byte(`"Revision":6`), 1))},
		{"wrong-format", sign(bytes.Replace(raw, []byte(TrustFormat), []byte("v2"), 1))},
		{"null", sign(trustJSON(t, TrustPolicy{TrustFormat, "lab", 5, nil}))},
		{"short-key", sign(trustJSON(t, TrustPolicy{TrustFormat, "lab", 5, map[string]manifest.Key{"local": {Public: pub[:1]}}}))},
		{"authority-is-leaf", sign(trustJSON(t, TrustPolicy{TrustFormat, "lab", 5, map[string]manifest.Key{"local": {Public: root}}}))},
		{"key-alias", sign(trustJSON(t, TrustPolicy{TrustFormat, "lab", 5, map[string]manifest.Key{"a": {Public: pub}, "b": {Public: pub, Revoked: true}}}))},
		{"oversize", make([]byte, 256<<10+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, anchor := trustDir(t), trustDir(t)
			putTrustFile(t, source, trustFile, tc.data)
			// Even an exact digest match cannot replace signature and schema checks.
			putTrustFile(t, anchor, anchorFile, trustJSON(t, TrustAnchor{5, sha256.Sum256(tc.data)}))
			if s, err := OpenSignedTrust(source, anchor, "lab", root); s != nil || !errors.Is(err, manifest.ErrUntrusted) {
				t.Fatal("accepted invalid authority or policy", err)
			}
		})
	}
}

func TestSignedTrustSourceFiles(t *testing.T) {
	root, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := trustJSON(t, TrustPolicy{TrustFormat, "lab", 1, map[string]manifest.Key{}})
	data := append(ed25519.Sign(priv, raw), raw...)
	checkpoint := trustJSON(t, TrustAnchor{1, sha256.Sum256(data)})
	for _, fault := range []string{"same-dir", "missing-anchor", "missing-source", "anchor-duplicate", "bad-mode", "insecure-dir", "hardlink", "symlink", "symlink-dir"} {
		t.Run(fault, func(t *testing.T) {
			source, anchor := trustDir(t), trustDir(t)
			if fault == "same-dir" {
				anchor = source
			}
			if fault != "missing-source" {
				putTrustFile(t, source, trustFile, data)
			}
			if fault != "missing-anchor" {
				putTrustFile(t, anchor, anchorFile, checkpoint)
			}
			file := filepath.Join(anchor, anchorFile)
			var err error
			switch fault {
			case "anchor-duplicate":
				putTrustFile(t, anchor, anchorFile, bytes.Replace(checkpoint, []byte(`"Revision":1`), []byte(`"Revision":2,"Revision":1`), 1))
			case "bad-mode":
				err = os.Chmod(file, 0644)
			case "insecure-dir":
				err = os.Chmod(source, 0755)
			case "hardlink":
				err = os.Link(file, filepath.Join(anchor, "another"))
			case "symlink":
				if err = os.Rename(file, file+".real"); err == nil {
					err = os.Symlink(file+".real", file)
				}
			case "symlink-dir":
				link := filepath.Join(trustDir(t), "anchor")
				err = os.Symlink(anchor, link)
				anchor = link
			}
			if err != nil {
				t.Fatal(err)
			}
			if s, err := OpenSignedTrust(source, anchor, "lab", root); s != nil || err == nil {
				t.Fatal("accepted insecure or incomplete source")
			}
		})
	}
}

func TestSignedTrustReload(t *testing.T) {
	root, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	source, anchor := trustDir(t), trustDir(t)
	publish := func(revision uint64, keys map[string]manifest.Key) {
		raw := trustJSON(t, TrustPolicy{TrustFormat, "lab", revision, keys})
		data := append(ed25519.Sign(priv, raw), raw...)
		putTrustFile(t, source, trustFile, data)
		putTrustFile(t, anchor, anchorFile, trustJSON(t, TrustAnchor{revision, sha256.Sum256(data)}))
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]manifest.Key{"local": {Public: pub}}
	t.Run("concurrent-close", func(t *testing.T) {
		publish(5, keys)
		dir, want, policy, call := testIntent(t)
		if err := CommitDesired(dir, 0, want); err != nil {
			t.Fatal(err)
		}
		synctest.Test(t, func(t *testing.T) {
			s, err := OpenSignedTrust(source, anchor, "lab", root)
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			allow := func(rpc.Method, string, string) bool {
				close(entered)
				<-release
				return false
			}
			go func() {
				if _, err := s.Resume(t.Context(), dir, want.Profile, policy, allow, call); !errors.Is(err, rpc.Denied) {
					t.Error(err)
				}
			}()
			<-entered
			go s.Close()
			synctest.Wait()
			// Close waits for Resume. A late notification must be
			// rejected without joining that wait.
			err = s.Reload()
			close(release)
			if !errors.Is(err, rpc.Unavailable) {
				t.Fatal("late reload", err)
			}
		})
	})
	for _, invalid := range []uint64{5, 6, 8} {
		publish(5, keys)
		s, err := OpenSignedTrust(source, anchor, "lab", root)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateTrust(6, keys); !errors.Is(err, rpc.Denied) {
			t.Fatal("accepted unsigned update", err)
		}
		publish(6, map[string]manifest.Key{})
		results := make(chan error, 4)
		for range cap(results) {
			go func() { results <- s.Reload() }()
		}
		for range cap(results) {
			if err := <-results; err != nil || s.Revision() != 6 {
				t.Fatal("idempotent reload", err, s.Revision())
			}
		}
		// Even if both files change, a live supervisor must reject rollback,
		// a different policy at revision 6, or skipping a revocation.
		publish(invalid, keys)
		if err := s.Reload(); !errors.Is(err, rpc.Conflict) {
			t.Fatal(invalid, err)
		}
		publish(7, keys)
		if err := s.Reload(); !errors.Is(err, rpc.Unavailable) {
			t.Fatal("reopened a failed supervisor", err)
		}
	}
}
