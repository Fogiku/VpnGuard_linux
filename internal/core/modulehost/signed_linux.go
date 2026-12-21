package modulehost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"syscall"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

const (
	TrustFormat = "vpnguard.module-trust.v1"
	trustFile   = "trust.v1"
	anchorFile  = "trust-anchor.v1"
)

// TrustPolicy is a full snapshot. trust.v1 contains the 64-byte Ed25519
// signature followed by the exact json.Marshal output it authenticates.
// Set Format to TrustFormat. Use at most 1024 distinct leaf keys, never
// the authority key. An empty object for Keys withdraws all grants.
type TrustPolicy struct {
	Format   string
	Domain   string
	Revision uint64
	Keys     map[string]manifest.Key
}

// TrustAnchor is provisioned by the trusted host outside module backups.
// trust-anchor.v1 contains json.Marshal of this checkpoint. SHA256 covers
// the entire signed file, so even a second valid signature over a different
// policy at the same revision cannot substitute for the approved release.
type TrustAnchor struct {
	Revision uint64
	SHA256   [sha256.Size]byte
}

type signedSource struct {
	mu                           sync.Mutex
	sourceDir, anchorDir, domain string
	root                         ed25519.PublicKey
	current                      TrustAnchor
}

// OpenSignedTrust verifies both files before exposing a supervisor. The
// host must independently pin the root and domain, protect the anchor
// against rollback, and trust the parent directories. Publish each file
// by synced atomic rename (0600 in separate 0700 directories), then call
// Reload outside module callbacks. No anchor is created from local data.
func OpenSignedTrust(sourceDir, anchorDir, domain string, root ed25519.PublicKey) (*TrustSupervisor, error) {
	if !rpc.ValidID(domain) || len(root) != ed25519.PublicKeySize {
		return nil, rpc.Validation
	}
	source := &signedSource{sourceDir: sourceDir, anchorDir: anchorDir, domain: domain, root: slices.Clone(root)}
	anchor, keys, err := source.load()
	if err != nil {
		return nil, err
	}
	source.current = anchor
	s, err := NewTrustSupervisor(anchor.Revision, keys)
	if err != nil {
		return nil, err
	}
	s.source = source
	return s, nil
}

// Reload revalidates the signed source on host notification and before
// each Resume. Re-reading the current checkpoint is idempotent. On lost
// trust or a gap the supervisor is terminal and all processes are fenced.
func (s *TrustSupervisor) Reload() error {
	source := s.source
	if source == nil {
		return rpc.Denied
	}
	// Serialize file reads until the publication lock is acquired. Never
	// hold the supervisor lock across file I/O or wait for a child under
	// either lock.
	source.mu.Lock()
	anchor, keys, err := source.load()
	s.mu.Lock()
	source.mu.Unlock()
	if s.closed {
		s.mu.Unlock()
		return rpc.Unavailable
	}
	if err == nil && anchor == source.current {
		s.mu.Unlock()
		return nil
	}
	if err == nil && anchor.Revision != s.revision+1 {
		err = rpc.Conflict
	}
	if err != nil {
		// Reject even a launch which has already loaded its package.
		s.closed = true
		s.mu.Unlock()
		return errors.Join(err, s.Close())
	}
	source.current = anchor
	s.revision, s.keys = anchor.Revision, keys
	revoked := s.fenceLocked()
	s.mu.Unlock()
	return reapRevoked(revoked)
}

func (source *signedSource) load() (TrustAnchor, map[string]manifest.Key, error) {
	var anchor TrustAnchor
	data, dir, err := readTrustFile(source.sourceDir, trustFile, 256<<10)
	if err != nil {
		return anchor, nil, err
	}
	checkpoint, external, err := readTrustFile(source.anchorDir, anchorFile, 4096)
	if err != nil {
		return anchor, nil, err
	}
	if os.SameFile(dir, external) || !canonicalTrustJSON(checkpoint, &anchor) ||
		anchor.Revision == 0 || anchor.SHA256 != sha256.Sum256(data) || len(data) <= ed25519.SignatureSize {
		return anchor, nil, manifest.ErrUntrusted
	}
	body := data[ed25519.SignatureSize:]
	var doc TrustPolicy
	if !ed25519.Verify(source.root, body, data[:ed25519.SignatureSize]) ||
		!canonicalTrustJSON(body, &doc) || doc.Format != TrustFormat || doc.Domain != source.domain ||
		doc.Revision != anchor.Revision || doc.Keys == nil || len(doc.Keys) > 1024 {
		return anchor, nil, manifest.ErrUntrusted
	}
	seen := make(map[string]bool, len(doc.Keys))
	for id, key := range doc.Keys {
		if !rpc.ValidID(id) || len(key.Public) != ed25519.PublicKeySize ||
			bytes.Equal(key.Public, source.root) || seen[string(key.Public)] {
			return anchor, nil, manifest.ErrUntrusted
		}
		seen[string(key.Public)] = true
	}
	return anchor, doc.Keys, nil
}

// Re-encoding rejects missing, duplicate, case-folded and unknown fields.
func canonicalTrustJSON(data []byte, target any) bool {
	if json.Unmarshal(data, target) != nil {
		return false
	}
	canonical, err := json.Marshal(target)
	return err == nil && bytes.Equal(canonical, data)
}

func readTrustFile(path, name string, limit int64) ([]byte, os.FileInfo, error) {
	const flags = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	fd, err := syscall.Open(path, flags|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	defer dir.Close()
	if privateFile(dir, syscall.S_IFDIR|0700) != nil {
		return nil, nil, manifest.ErrUntrusted
	}
	info, err := dir.Stat()
	if err != nil {
		return nil, nil, err
	}
	n, err := syscall.Openat(fd, name, flags|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(n), name)
	defer file.Close()
	if privateFile(file, syscall.S_IFREG|0600) != nil {
		return nil, nil, manifest.ErrUntrusted
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > limit {
		return nil, nil, manifest.ErrUntrusted
	}
	return data, info, nil
}
