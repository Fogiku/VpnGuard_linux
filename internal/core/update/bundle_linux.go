// Package update rehearses offline Core installation and rollback. It never
// executes a package or grants a network executor ownership of resources.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"runtime"
)

// Compatibility is exact for this pilot. A migration, including one that
// could prevent the previous Core from reopening its data, is out of scope.
type Compatibility struct {
	Architecture string
	Schema       int
	Executor     uint32
	SDK          uint32
}

type Manifest struct {
	Version       uint64 // strictly increasing release number
	Compatibility Compatibility
	Bytes         int64
	Core          [32]byte
	SBOM          [32]byte
	Provenance    [32]byte
}

// SigningBytes binds the component, OS and format as well as all metadata.
// A trusted builder signs these bytes outside the installation.
func (m Manifest) SigningBytes() []byte {
	b, _ := json.Marshal(m) // fixed fields, no maps or custom encoders
	return append([]byte("vpnguard/core/linux/v1\x00"), b...)
}

// Bundle contains raw bytes, never package-controlled paths or scripts.
type Bundle struct {
	Manifest   Manifest
	Signature  []byte
	Core       []byte
	SBOM       []byte
	Provenance []byte
}

const (
	maxCore     = 128 << 20
	maxDocument = 4 << 20
)

var ErrRelease = errors.New("untrusted or incompatible Core release")

// Trust comes from the installer, never from the package or restored store.
// The host must review the actual build origin and SBOM. This check binds
// their exact contents to the signed release.
type Trust struct {
	Key           ed25519.PublicKey
	Minimum       uint64
	Review        *ReviewPolicy `json:",omitempty"`
	Compatibility Compatibility
}

func (t Trust) Verify(b Bundle) error {
	m := b.Manifest
	c := t.Compatibility
	if len(t.Key) != ed25519.PublicKeySize || t.Minimum == 0 || m.Version < t.Minimum ||
		c != m.Compatibility || c.Architecture != runtime.GOARCH || c.Schema <= 0 || c.Executor == 0 || c.SDK == 0 ||
		len(b.Core) == 0 || len(b.Core) > maxCore || m.Bytes != int64(len(b.Core)) ||
		len(b.SBOM) == 0 || len(b.SBOM) > maxDocument || len(b.Provenance) == 0 || len(b.Provenance) > maxDocument ||
		!ed25519.Verify(t.Key, m.SigningBytes(), b.Signature) ||
		m.Core != sha256.Sum256(b.Core) || m.SBOM != sha256.Sum256(b.SBOM) || m.Provenance != sha256.Sum256(b.Provenance) {
		return ErrRelease
	}
	if t.Review != nil {
		return t.Review.verify(b)
	}
	return nil
}
