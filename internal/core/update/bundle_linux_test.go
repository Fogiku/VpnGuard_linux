package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"runtime"
	"testing"
)

func TestUpdateTrust(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := Trust{Key: pub, Minimum: 8, Compatibility: Compatibility{Architecture: runtime.GOARCH, Schema: 2, Executor: 3, SDK: 1}}
	b := Bundle{Core: []byte("core bytes"), SBOM: []byte("components"), Provenance: []byte("source")}
	b.Manifest = Manifest{Version: 9, Compatibility: trust.Compatibility, Bytes: int64(len(b.Core)),
		Core: sha256.Sum256(b.Core), SBOM: sha256.Sum256(b.SBOM), Provenance: sha256.Sum256(b.Provenance)}
	b.Signature = ed25519.Sign(key, b.Manifest.SigningBytes())
	if err := trust.Verify(b); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Bundle){
		"size":       func(b *Bundle) { b.Manifest.Bytes++ },
		"older":      func(b *Bundle) { b.Manifest.Version = 7 },
		"platform":   func(b *Bundle) { b.Manifest.Compatibility.Architecture = "foreign" },
		"executor":   func(b *Bundle) { b.Manifest.Compatibility.Executor++ },
		"sdk":        func(b *Bundle) { b.Manifest.Compatibility.SDK++ },
		"migration":  func(b *Bundle) { b.Manifest.Compatibility.Schema++ },
		"image":      func(b *Bundle) { b.Core = []byte("fake bytes") },
		"sbom":       func(b *Bundle) { b.SBOM = []byte("changed") },
		"provenance": func(b *Bundle) { b.Provenance = []byte("changed") },
		"missing":    func(b *Bundle) { b.Provenance = nil; b.Manifest.Provenance = sha256.Sum256(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			mutate(&changed)
			// A valid signature alone must not waive the local policy.
			changed.Signature = ed25519.Sign(key, changed.Manifest.SigningBytes())
			if err := trust.Verify(changed); !errors.Is(err, ErrRelease) {
				t.Fatal(err)
			}
		})
	}
	for _, k := range []ed25519.PublicKey{nil, pub[:1], make([]byte, ed25519.PublicKeySize)} {
		other := trust
		other.Key = k
		if err := other.Verify(b); !errors.Is(err, ErrRelease) {
			t.Fatal(err)
		}
	}
	b.Manifest.Version++
	if err := trust.Verify(b); !errors.Is(err, ErrRelease) {
		t.Fatal(err)
	}
}
