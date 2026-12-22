package manifest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
)

var (
	ErrUntrusted = errors.New("untrusted module signature")
	ErrIntegrity = errors.New("module artifact digest mismatch")
)

// Key comes from the loader's trust store, never from the package.
type Key struct {
	Public  ed25519.PublicKey
	Revoked bool
}

// Verified binds metadata to a checked artifact digest. The zero value is
// invalid. A loader must deploy the same immutable bytes it passed to Verify.
type Verified struct {
	manifest Manifest
	protocol Protocol
}

// Protocol reports the intersection chosen when the signature was verified.
// The zero Verified has no negotiated versions.
func (v Verified) Protocol() Protocol { return v.protocol }

// Manifest gives the caller its own copy, including all slices.
func (v Verified) Manifest() Manifest {
	m := v.manifest
	m.APIVersions = slices.Clone(m.APIVersions)
	m.SDKVersions = slices.Clone(m.SDKVersions)
	m.Dependencies = slices.Clone(m.Dependencies)
	m.Capabilities = slices.Clone(m.Capabilities)
	m.Permissions = slices.Clone(m.Permissions)
	return m
}

// Verify authenticates the canonical manifest with a detached Ed25519
// signature and checks the package bytes before any extraction or execution.
func Verify(data, artifact, signature []byte, trust map[string]Key) (Verified, error) {
	m, err := Parse(data)
	if err != nil {
		return Verified{}, err
	}
	key, ok := trust[m.SignatureID]
	if !ok || key.Revoked || len(key.Public) != ed25519.PublicKeySize {
		return Verified{}, ErrUntrusted
	}
	signed, err := m.Canonical()
	if err != nil {
		return Verified{}, err
	}
	if !ed25519.Verify(key.Public, signed, signature) {
		return Verified{}, ErrUntrusted
	}
	sum := sha256.Sum256(artifact)
	if hex.EncodeToString(sum[:]) != m.ArtifactDigest {
		return Verified{}, ErrIntegrity
	}
	protocol, err := m.NegotiateV1()
	if err != nil {
		return Verified{}, err
	}
	return Verified{manifest: m, protocol: protocol}, nil
}
