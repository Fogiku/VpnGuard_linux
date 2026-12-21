// Package manifest implements the v1 classifier package contract.
// Parsing and compatibility checks alone do not authenticate a package.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

var (
	ErrInvalid      = errors.New("invalid module manifest")
	ErrIncompatible = errors.New("incompatible module version")
	ErrDependency   = errors.New("invalid module dependency graph")
)

const maxPositive = 1<<53 - 1

// PolicyObserve requests the restricted policy event projection. A host
// grant is still required. This does not authorize full policy snapshots.
const PolicyObserve = "policy.observe"

var (
	id      = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	version = regexp.MustCompile(`^[0-9]+[.][0-9]+[.][0-9]+$`)
	digest  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Keep fields in canonical key order for signing (see Canonical).
type Limits struct {
	CPUMillis  uint64 `json:"cpuMillis"` // per second
	FDs        uint64 `json:"fds"`
	MemoryMiB  uint64 `json:"memoryMiB"`
	QueueBytes uint64 `json:"queueBytes"`
}

type Manifest struct {
	APIVersions      []uint64 `json:"apiVersions"`
	ArtifactDigest   string   `json:"artifactDigest"`
	Capabilities     []string `json:"capabilities"`
	DataVersion      uint64   `json:"dataVersion"`
	Dependencies     []string `json:"dependencies"`
	Kind             string   `json:"kind"`
	Limits           Limits   `json:"limits"`
	MigrationVersion uint64   `json:"migrationVersion"`
	ModuleID         string   `json:"moduleId"`
	Permissions      []string `json:"permissions"`
	SchemaVersion    uint64   `json:"schemaVersion"`
	SDKVersions      []uint64 `json:"sdkVersions"`
	SignatureID      string   `json:"signatureId"`
	Version          string   `json:"version"`
}

// NewV1 preserves the original classifier's minimal permission set. The
// publisher must explicitly request PolicyObserve before signing.
func NewV1(moduleID, version, signatureID string, artifact []byte, limits Limits) Manifest {
	sum := sha256.Sum256(artifact)
	return Manifest{
		Kind: "module.manifest", SchemaVersion: 1, ModuleID: moduleID, Version: version,
		SignatureID: signatureID, ArtifactDigest: hex.EncodeToString(sum[:]),
		APIVersions: []uint64{1}, SDKVersions: []uint64{1}, Dependencies: []string{},
		Capabilities: []string{"flow.classifier"}, Permissions: []string{"flow.observe"},
		Limits: limits, DataVersion: 1, MigrationVersion: 1,
	}
}

// Decode exactly the required fields once each. encoding/json normally
// folds case and allows duplicate keys, including escaped equivalents.
func object(data []byte, fields map[string]any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return ErrInvalid
	}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] == nil {
			return fmt.Errorf("%w: unknown or repeated field", ErrInvalid)
		}
		if err := d.Decode(fields[name]); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, name)
		}
		delete(fields, name)
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || len(fields) != 0 {
		return ErrInvalid
	}
	return nil
}

// Parse reads a single v1 JSON value. Integers use decimal integer literals.
// The input limit also bounds work on malformed arrays and escaped keys.
func Parse(data []byte) (Manifest, error) {
	var m Manifest
	if len(data) > 32*1024 || !json.Valid(data) {
		return Manifest{}, ErrInvalid
	}
	var limits json.RawMessage
	if err := object(data, map[string]any{
		"kind": &m.Kind, "schemaVersion": &m.SchemaVersion, "moduleId": &m.ModuleID,
		"version": &m.Version, "artifactDigest": &m.ArtifactDigest, "signatureId": &m.SignatureID,
		"apiVersions": &m.APIVersions, "sdkVersions": &m.SDKVersions, "dependencies": &m.Dependencies,
		"capabilities": &m.Capabilities, "permissions": &m.Permissions, "limits": &limits,
		"dataVersion": &m.DataVersion, "migrationVersion": &m.MigrationVersion,
	}); err != nil {
		return Manifest{}, err
	}
	if err := object(limits, map[string]any{
		"cpuMillis": &m.Limits.CPUMillis, "fds": &m.Limits.FDs,
		"memoryMiB": &m.Limits.MemoryMiB, "queueBytes": &m.Limits.QueueBytes,
	}); err != nil {
		return Manifest{}, err
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func positive(n uint64) bool { return n > 0 && n <= maxPositive }

func unique[T comparable](values []T, valid func(T) bool) bool {
	for i, value := range values {
		if !valid(value) || slices.Contains(values[:i], value) {
			return false
		}
	}
	return true
}

func versions(values []uint64) bool {
	return len(values) > 0 && len(values) <= 8 && unique(values, positive)
}

// Exact lists preserve the original signed encoding and leave every other
// combination (including the extra permission alone) outside the contract.
func classifierPermissions(permissions []string) bool {
	return slices.Equal(permissions, []string{"flow.observe"}) ||
		slices.Equal(permissions, []string{"flow.observe", PolicyObserve})
}

func (m Manifest) Validate() error {
	switch {
	case m.Kind != "module.manifest" || m.SchemaVersion != 1:
		return fmt.Errorf("%w: kind or schemaVersion", ErrInvalid)
	case !id.MatchString(m.ModuleID) || !id.MatchString(m.SignatureID) || !digest.MatchString(m.ArtifactDigest):
		return fmt.Errorf("%w: identity or digest", ErrInvalid)
	case len(m.Version) > 32 || !version.MatchString(m.Version) || !versions(m.APIVersions) || !versions(m.SDKVersions) ||
		!positive(m.DataVersion) || !positive(m.MigrationVersion):
		return fmt.Errorf("%w: versions", ErrInvalid)
	case m.Dependencies == nil || len(m.Dependencies) > 32 || !unique(m.Dependencies, id.MatchString):
		return fmt.Errorf("%w: dependencies", ErrInvalid)
	case !slices.Equal(m.Capabilities, []string{"flow.classifier"}) || !classifierPermissions(m.Permissions):
		return fmt.Errorf("%w: classifier permissions", ErrInvalid)
	case !positive(m.Limits.MemoryMiB) || !positive(m.Limits.FDs) || !positive(m.Limits.CPUMillis) || !positive(m.Limits.QueueBytes):
		return fmt.Errorf("%w: limits", ErrInvalid)
	}
	return nil
}

// Protocol is a concrete API and SDK pair supported by this host. A
// module release version and its data versions are independent of this pair.
type Protocol struct {
	API, SDK uint64
}

// NegotiateV1 selects only an implemented pair. A module advertising a
// newer version alongside v1 must still speak v1 on this host. Neither
// list order nor the release version can influence that selection.
func (m Manifest) NegotiateV1() (Protocol, error) {
	if err := m.Validate(); err != nil {
		return Protocol{}, err
	}
	host := Protocol{API: 1, SDK: 1}
	if !slices.Contains(m.APIVersions, host.API) || !slices.Contains(m.SDKVersions, host.SDK) ||
		m.DataVersion != 1 || m.MigrationVersion != 1 {
		return Protocol{}, ErrIncompatible
	}
	return host, nil
}

func (m Manifest) CompatibleV1() error {
	_, err := m.NegotiateV1()
	return err
}

// Canonical encodes the signed bytes. All v1 keys and string values are
// restricted to safe ASCII, numbers to exact positive integers. Ordered
// fields, compact JSON and unchanged array order give canonical JSON here.
func (m Manifest) Canonical() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}
