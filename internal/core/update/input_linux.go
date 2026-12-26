package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"

	"vpnguard/internal/core/store"
)

// LoadInstaller reads host-provided policy, never a package-supplied key.
// The administrator owns the entire parent path. Use the canonical encoding
// returned by json.Marshal(Installer), a private file and absolute paths.
func LoadInstaller(path string) (Installer, error) {
	var i Installer
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Installer{}, store.ErrIntegrity
	}
	b, err := read(path, 16<<10)
	if err != nil {
		return Installer{}, err
	}
	if json.Unmarshal(b, &i) != nil {
		return Installer{}, store.ErrIntegrity
	}
	want, err := json.Marshal(i)
	if err != nil || !bytes.Equal(b, want) {
		return Installer{}, store.ErrIntegrity
	}
	return i, nil
}

// LoadRelease accepts a private directory with exactly named inputs. Read
// the detached signature and canonical manifest before the large payloads.
// Paths, installation parameters and trust policy never come from the release.
func (t Trust) LoadRelease(dir string) (Bundle, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return Bundle{}, ErrRelease
	}
	d, err := private(dir, true)
	if err != nil {
		return Bundle{}, err
	}
	defer d.Close()
	var b Bundle
	raw, err := read(filepath.Join(dir, "manifest.json"), 4096)
	if err != nil {
		return Bundle{}, err
	}
	if json.Unmarshal(raw, &b.Manifest) != nil {
		return Bundle{}, ErrRelease
	}
	want, err := json.Marshal(b.Manifest)
	if err != nil || !bytes.Equal(raw, want) {
		return Bundle{}, ErrRelease
	}
	b.Signature, err = read(filepath.Join(dir, "signature"), ed25519.SignatureSize)
	if err != nil {
		return Bundle{}, err
	}
	if len(t.Key) != ed25519.PublicKeySize || !ed25519.Verify(t.Key, b.Manifest.SigningBytes(), b.Signature) {
		return Bundle{}, ErrRelease
	}
	return t.loadPayload(dir, b)
}

// TrialCore is valid only inside Installer.Apply's synchronous probe. The
// caller already holds the installation lock. Reopen the private staged
// files, require the exact durable trial and check its immutable DB again.
// The supervisor must pin the returned bytes before executing them.
func (i Installer) TrialCore(ctx context.Context, slot Slot) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, err := private(i.Directory, true)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	r, err := i.load(d)
	if err != nil {
		return nil, err
	}
	if r.Trial == nil || i.slot(r.Trial.Candidate, r.Highest) != slot {
		return nil, ErrRecovery
	}
	if limit, ok := ctx.Deadline(); !ok || limit.After(r.Trial.Deadline) {
		return nil, ErrRecovery
	}
	b, err := i.readImage(r.Trial.Candidate)
	if err != nil {
		return nil, err
	}
	if err = checkFrozen(filepath.Join(slot.Directory, "core.db"), r.Backup.Receipt); err != nil {
		return nil, err
	}
	if err = i.confirmed(ctx, r.Head); err != nil {
		return nil, err
	}
	return b.Core, ctx.Err()
}
