package update

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"sort"
	"strings"
)

// BuildApproval is provisioned out-of-band by the installer. A signed
// manifest alone cannot authorize an unknown builder or a new artifact.
type BuildApproval struct {
	Version           uint64
	Builder, Revision string
	Core              [32]byte
}
type ReviewPolicy struct {
	Releases []BuildApproval
}
type component struct{ Path, Version, Sum string }
type inventory struct {
	Format, Entry, Toolchain, Architecture string
	Modules                                []component
}
type provenance struct {
	Format    string
	Source    BuildApproval
	Inventory [32]byte
}

func (a BuildApproval) valid() bool {
	if a.Version == 0 || a.Core == [32]byte{} || len(a.Builder) == 0 || len(a.Builder) > 96 || len(a.Revision) != 40 || strings.ToLower(a.Revision) != a.Revision {
		return false
	}
	if _, err := hex.DecodeString(a.Revision); err != nil || a.Revision == strings.Repeat("0", 40) {
		return false
	}
	for _, r := range a.Builder {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// BuildDocuments emits the pilot's canonical Go module inventory and
// provenance. Check binary settings directly. Source identity is anchored
// in the approved digest when the builder omits VCS stamps.
func BuildDocuments(core []byte, approval BuildApproval) ([]byte, []byte, error) {
	if len(core) > maxCore || !approval.valid() || sha256.Sum256(core) != approval.Core {
		return nil, nil, ErrRelease
	}
	info, err := buildinfo.Read(bytes.NewReader(core))
	if err != nil || info.Path != "vpnguard/cmd/vpnguard-core" || info.Main.Path != "vpnguard" || info.Main.Replace != nil || info.GoVersion == "" || len(info.Deps) > 4096 {
		return nil, nil, ErrRelease
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		if _, exists := settings[s.Key]; exists {
			return nil, nil, ErrRelease
		}
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != "linux" || settings["GOARCH"] != runtime.GOARCH || settings["CGO_ENABLED"] != "0" || settings["-trimpath"] != "true" || settings["-tags"] != "corepilot" {
		return nil, nil, ErrRelease
	}
	if settings["vcs"] != "" || settings["vcs.revision"] != "" || settings["vcs.modified"] != "" {
		if settings["vcs"] != "git" || settings["vcs.revision"] != approval.Revision || settings["vcs.modified"] != "false" {
			return nil, nil, ErrRelease
		}
	}
	doc := inventory{Format: "vpnguard.go-modules.v1", Entry: info.Path, Toolchain: info.GoVersion, Architecture: runtime.GOARCH}
	seen := map[string]bool{}
	for _, m := range info.Deps {
		if m == nil || m.Path == "" || seen[m.Path] || m.Version == "" || m.Replace != nil || !strings.HasPrefix(m.Sum, "h1:") {
			return nil, nil, ErrRelease
		}
		seen[m.Path] = true
		doc.Modules = append(doc.Modules, component{m.Path, m.Version, m.Sum})
	}
	sort.Slice(doc.Modules, func(i, j int) bool { return doc.Modules[i].Path < doc.Modules[j].Path })
	sbom, err := json.Marshal(doc)
	if err != nil || len(sbom) > maxDocument {
		return nil, nil, ErrRelease
	}
	source, err := json.Marshal(provenance{Format: "vpnguard.build.v1", Source: approval, Inventory: sha256.Sum256(sbom)})
	return sbom, source, err
}

func (p ReviewPolicy) verify(b Bundle) error {
	if len(p.Releases) == 0 || len(p.Releases) > 16 {
		return ErrRelease
	}
	var matched BuildApproval
	var last uint64
	for _, a := range p.Releases {
		if !a.valid() || a.Version <= last {
			return ErrRelease
		}
		last = a.Version
		if a.Version == b.Manifest.Version {
			matched = a
		}
	}
	if matched.Core != b.Manifest.Core {
		return ErrRelease
	}
	sbom, source, err := BuildDocuments(b.Core, matched)
	if err != nil || !bytes.Equal(b.SBOM, sbom) || !bytes.Equal(b.Provenance, source) {
		return ErrRelease
	}
	return nil
}
