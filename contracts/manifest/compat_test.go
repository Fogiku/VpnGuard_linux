package manifest

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
)

func TestPolicyProjectionNeedsExplicitSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]Key{"key": {Public: pub}}
	m := fixture("probe")
	if !slices.Equal(m.Permissions, []string{"flow.observe"}) {
		t.Fatal(m.Permissions)
	}
	old, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	m.Permissions = append(m.Permissions, PolicyObserve)
	extended, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("package")
	if _, err := Verify(extended, artifact, ed25519.Sign(priv, old), trust); !errors.Is(err, ErrUntrusted) {
		t.Fatal("extended permission without matching signature", err)
	}
	verified, err := Verify(extended, artifact, ed25519.Sign(priv, extended), trust)
	if err != nil || !slices.Equal(verified.Manifest().Permissions, m.Permissions) {
		t.Fatal(verified, err)
	}
	for _, permissions := range [][]string{
		{PolicyObserve}, {PolicyObserve, "flow.observe"},
		{"flow.observe", "flow.observe"}, {"flow.observe", PolicyObserve, PolicyObserve},
		{"flow.observe", "policy.read"}, {"flow.observe", PolicyObserve, "snapshot.read"},
	} {
		m.Permissions = permissions
		if _, err := m.Canonical(); !errors.Is(err, ErrInvalid) {
			t.Fatal(permissions, err)
		}
	}
}

func TestSignedProtocolListsCannotBeRewritten(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := fixture("probe")
	m.APIVersions = []uint64{2}
	m.SDKVersions = []uint64{2}
	data, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	m.APIVersions = []uint64{2, 1}
	m.SDKVersions = []uint64{1, 2}
	modified, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(modified, []byte("package"), ed25519.Sign(priv, data), map[string]Key{"key": {Public: pub}})
	if !errors.Is(err, ErrUntrusted) || v.Protocol() != (Protocol{}) {
		t.Fatal(v, err)
	}
}
