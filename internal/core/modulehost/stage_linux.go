package modulehost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/moduleloader"
)

// StagePilot prepares an unpublished, empty directory. The trusted installer
// holds the catalog lock and supplies a fresh generation. The old intent and
// its retry budget are untouched even when a later validation fails.
func (s *TrustSupervisor) StagePilot(previous, next string, want Desired, observe, rollback bool, pkg []byte) (version string, err error) {
	if err := s.Reload(); err != nil {
		return "", err
	}
	s.mu.Lock()
	keys := s.keys
	s.mu.Unlock()
	if previous != "" {
		lock, err := lockIntent(previous)
		if err != nil {
			return "", err
		}
		defer lock.Close()
		old, err := lock.read()
		if err != nil {
			return "", err
		}
		if old.Desired.Profile != want.Profile || old.Desired.Generation >= want.Generation ||
			old.RequireCgroup || old.RequireNamespaces || old.FilesystemUID != 0 || old.PermanentName != "" {
			return "", rpc.Denied
		}
		// Only an actual package change or enable/disable may reset attempts.
		if (old.Desired.Enabled == want.Enabled) != (rollback || len(pkg) > 0) {
			return "", rpc.Conflict
		}
		source, err := moduleloader.Open(previous, "probe", keys)
		if err != nil {
			return "", err
		}
		defer source.Close()
		if err := source.CopyTo(next, old.Desired.ManifestSHA256); err != nil {
			return "", err
		}
	}
	store, err := moduleloader.Open(next, "probe", keys)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	switch {
	case rollback && len(pkg) != 0:
		return "", rpc.Validation
	case rollback:
		if err := store.Rollback(); err != nil {
			return "", err
		}
	case len(pkg) != 0:
		data, payload, ok := bytes.Cut(pkg, []byte{'\n'})
		if !ok || len(payload) <= ed25519.SignatureSize {
			return "", rpc.Validation
		}
		if err := store.Install(data, payload[ed25519.SignatureSize:], payload[:ed25519.SignatureSize]); err != nil {
			return "", err
		}
	case previous == "":
		return "", rpc.Validation
	}
	image, err := store.Current()
	if err != nil {
		return "", err
	}
	defer image.Close()
	m := image.Verified().Manifest()
	if len(m.Dependencies) != 0 {
		return "", manifest.ErrDependency // v1 supports local edges between probe instances only
	}
	if observe && !slices.Contains(m.Permissions, manifest.PolicyObserve) {
		return "", rpc.Denied
	}
	data, err := m.Canonical()
	if err != nil {
		return "", err
	}
	want.ManifestSHA256 = sha256.Sum256(data)
	return m.Version, CommitDesired(next, 0, want)
}

// VerifyPilotPackage rejects bad input before interrupting an active group.
// StagePilot still rechecks trust and the independently copied package.
func (s *TrustSupervisor) VerifyPilotPackage(pkg []byte, observe bool) (manifest.Manifest, error) {
	if err := s.Reload(); err != nil {
		return manifest.Manifest{}, err
	}
	s.mu.Lock()
	keys := s.keys
	s.mu.Unlock()
	m, err := moduleloader.VerifyPackage("probe", keys, pkg)
	if err != nil {
		return manifest.Manifest{}, err
	}
	if len(m.Dependencies) != 0 {
		return manifest.Manifest{}, manifest.ErrDependency
	}
	if observe && !slices.Contains(m.Permissions, manifest.PolicyObserve) {
		return manifest.Manifest{}, rpc.Denied
	}
	return m, nil
}
