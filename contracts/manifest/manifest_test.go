package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The first object in docs/core-v2/contracts/platform.example.json.
const example = `{
  "kind":"module.manifest", "schemaVersion":1, "moduleId":"classifier", "version":"1.0.0",
  "artifactDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "signatureId":"sig-1", "apiVersions":[1], "sdkVersions":[1], "dependencies":[],
  "capabilities":["flow.classifier"], "permissions":["flow.observe"],
  "limits":{"memoryMiB":64,"cpuMillis":250,"fds":64,"queueBytes":262144},
  "dataVersion":1, "migrationVersion":1
}`

func TestCanonicalFixture(t *testing.T) {
	m, err := Parse([]byte(example))
	if err != nil || m.CompatibleV1() != nil {
		t.Fatal(m, err)
	}
	data, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	// Map keys are sorted by the standard library independently of field order.
	var fields map[string]any
	if err := json.Unmarshal([]byte(example), &fields); err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(fields)
	if err != nil || !bytes.Equal(data, want) {
		t.Fatalf("canonical %s want %s: %v", data, want, err)
	}
	for key, saved := range fields {
		delete(fields, key)
		input, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(input); !errors.Is(err, ErrInvalid) {
			t.Errorf("missing %s: %v", key, err)
		}
		fields[key] = saved
	}
}

func TestMalformedManifest(t *testing.T) {
	for _, change := range [][2]string{
		{`"kind"`, `"Kind"`},
		{`"kind"`, `"unexpected":1,"kind"`},
		{`"kind"`, `"kind":"module.manifest","k\u0069nd"`},
		{`"schemaVersion":1`, `"schemaVersion":2`},
		{`"classifier"`, `"../probe"`},
		{`"1.0.0"`, `"1.0.0-beta"`},
		{`"sig-1"`, `"invalid key"`},
		{`aaaaaaaa`, `AAAAAAAA`},
		{`"apiVersions":[1]`, `"apiVersions":[1,1]`},
		{`"apiVersions":[1]`, `"apiVersions":[1,2,3,4,5,6,7,8,9]`},
		{`"sdkVersions":[1]`, `"sdkVersions":[]`},
		{`"sdkVersions":[1]`, `"sdkVersions":[null]`},
		{`"dependencies":[]`, `"dependencies":null`},
		{`"dependencies":[]`, `"dependencies":["other","other"]`},
		{`"flow.classifier"`, `"unknown"`},
		{`"flow.observe"`, `"flow.observe","network.write"`},
		{`"fds":64`, `"fds":64,"fds":1`},
		{`"fds":64`, `"fds":64,"cpu":8`},
		{`"fds":64`, `"FDS":64`},
		{`"fds":64`, `"fds":0`},
		{`"fds":64`, `"fds":null`},
		{`"fds":64`, `"fds":9007199254740992`},
		{`"dataVersion":1`, `"dataVersion":1.5`},
		{`"migrationVersion":1`, `"migrationVersion":-1`},
		{`"migrationVersion":1`, `"migrationVersion":1} {`},
	} {
		input := strings.Replace(example, change[0], change[1], 1)
		if _, err := Parse([]byte(input)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", change[1], err)
		}
	}
	for _, data := range []string{"null", "[]", example + "{}", strings.Repeat(" ", 32*1024) + example} {
		if _, err := Parse([]byte(data)); !errors.Is(err, ErrInvalid) {
			t.Errorf("malformed input returned %v", err)
		}
	}
}

func fixture(id string, deps ...string) Manifest {
	m := NewV1(id, "1.0.0", "key", []byte("package"), Limits{MemoryMiB: 64, CPUMillis: 250, FDs: 64, QueueBytes: 262144})
	m.Dependencies = append(m.Dependencies, deps...)
	return m
}

func TestVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]Key{"key": {Public: pub}}
	m := fixture("probe", "base")
	m.SDKVersions = []uint64{3, 1}
	signed, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, signed)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("package")
	v, err := Verify(data, artifact, signature, trust)
	if err != nil {
		t.Fatal(err)
	}
	copy := v.Manifest()
	copy.Dependencies[0], copy.Permissions[0], copy.Capabilities[0] = "new", "root", "other"
	copy.SDKVersions[0], copy.APIVersions[0] = 4, 9
	if got, err := v.Manifest().Canonical(); err != nil || !bytes.Equal(got, signed) {
		t.Fatal("verified metadata was mutable", err)
	}
	for _, tc := range []struct {
		name                      string
		data, artifact, signature []byte
		trust                     map[string]Key
		want                      error
	}{
		{"unknown key", data, artifact, signature, nil, ErrUntrusted},
		{"short key", data, artifact, signature, map[string]Key{"key": {Public: pub[:4]}}, ErrUntrusted},
		{"revoked", data, artifact, signature, map[string]Key{"key": {Public: pub, Revoked: true}}, ErrUntrusted},
		{"no signature", data, artifact, nil, trust, ErrUntrusted},
		{"tampered metadata", bytes.Replace(data, []byte("1.0.0"), []byte("1.0.1"), 1), artifact, signature, trust, ErrUntrusted},
		{"tampered package", data, []byte("other"), signature, trust, ErrIntegrity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Verify(tc.data, tc.artifact, tc.signature, tc.trust)
			if !errors.Is(err, tc.want) || got.Manifest().Validate() == nil {
				t.Fatal(got, err)
			}
		})
	}
	for _, mutate := range []func(*Manifest){
		func(m *Manifest) { m.APIVersions = []uint64{2} },
		func(m *Manifest) { m.SDKVersions = []uint64{2} },
		func(m *Manifest) { m.DataVersion = 2 },
		func(m *Manifest) { m.MigrationVersion = 2 },
	} {
		candidate := v.Manifest()
		mutate(&candidate)
		data, err := candidate.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(data, artifact, ed25519.Sign(priv, data), trust); !errors.Is(err, ErrIncompatible) {
			t.Fatal(candidate, err)
		}
	}
}

func TestOrder(t *testing.T) {
	if order, err := Order(nil); err != nil || len(order) != 0 {
		t.Fatal(order, err)
	}
	group := []Manifest{fixture("a", "c", "b"), fixture("b", "d"), fixture("c", "d"), fixture("d")}
	for range 2 {
		got, err := Order(group)
		if err != nil || !slices.Equal(got, []string{"d", "b", "c", "a"}) {
			t.Fatal(got, err)
		}
		slices.Reverse(group)
	}
	for _, modules := range [][]Manifest{
		{fixture("a"), fixture("a")},
		{fixture("a"), fixture("b", "missing")},
		{fixture("self", "self")},
		{fixture("a", "b"), fixture("b", "c"), fixture("c", "a")},
	} {
		if order, err := Order(modules); !errors.Is(err, ErrDependency) || order != nil {
			t.Fatal(order, err)
		}
	}
	group[0].SDKVersions = []uint64{2}
	if order, err := Order(group); !errors.Is(err, ErrIncompatible) || order != nil {
		t.Fatal(order, err)
	}
}
