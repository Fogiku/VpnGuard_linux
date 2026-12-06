package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

const dependencyIntegrityKey = "dependencies.integrity"
const maxDependencyBinary = 256 << 20

type dependencyBaseline struct {
	Version string `json:"version,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

type dependencyIntegrity struct {
	ID           string `json:"id"`
	Version      string `json:"version,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	VersionCheck string `json:"versionCheck"`
	HashCheck    string `json:"hashCheck"`
}

func validateDependencyBaseline(values map[string]dependencyBaseline) error {
	known := make(map[string]bool, len(runtimeComponents))
	for _, component := range runtimeComponents {
		known[component.id] = true
	}
	for id, expected := range values {
		if !known[id] {
			return fmt.Errorf("неизвестный компонент %q", id)
		}
		if expected.Version == "" && expected.SHA256 == "" {
			return fmt.Errorf("%s: укажите версию или SHA-256", id)
		}
		if expected.Version != "" && !debianVersion.MatchString(strings.TrimPrefix(expected.Version, "v")) {
			return fmt.Errorf("%s: неверный формат версии", id)
		}
		if expected.SHA256 != "" {
			raw, err := hex.DecodeString(expected.SHA256)
			if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != expected.SHA256 {
				return fmt.Errorf("%s: SHA-256 должен содержать 64 строчных шестнадцатеричных цифры", id)
			}
		}
	}
	return nil
}

func dependencyDigest(executable string) (string, error) {
	file, err := os.Open(executable)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxDependencyBinary {
		return "", errors.New("компонент не является обычным файлом допустимого размера")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, maxDependencyBinary+1))
	if err != nil {
		return "", err
	}
	if n > maxDependencyBinary || n != info.Size() {
		return "", errors.New("размер компонента изменился в ходе проверки")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func integrityResult(expected, actual string) string {
	switch {
	case expected == "":
		return "unconfigured"
	case actual == "":
		return "unavailable"
	case expected == actual:
		return "match"
	default:
		return "mismatch"
	}
}

func readDependencyIntegrity() (map[string]any, error) {
	inventory, err := readDependencyReport()
	if err != nil {
		return nil, err
	}
	results, err := checkDependencyIntegrity(inventory)
	if err != nil {
		return nil, err
	}
	return map[string]any{"schemaVersion": 1, "simulation": Sim, "components": results}, nil
}

func checkDependencyIntegrity(inventory dependencyReport) ([]dependencyIntegrity, error) {
	values := map[string]dependencyBaseline{}
	if raw := cfg(dependencyIntegrityKey, ""); raw != "" {
		if err := json.Unmarshal([]byte(raw), &values); err != nil {
			return nil, err
		}
		if err := validateDependencyBaseline(values); err != nil {
			return nil, err
		}
	}
	if !dependencyScanMu.TryLock() {
		return nil, errors.New("проверка зависимостей уже выполняется")
	}
	defer dependencyScanMu.Unlock()

	observed := make(map[string]dependencyStatus, len(inventory.Components))
	for _, component := range inventory.Components {
		observed[component.ID] = component
	}
	results := make([]dependencyIntegrity, 0, len(runtimeComponents))
	for _, spec := range runtimeComponents {
		expected := values[spec.id]
		version := observed[spec.id].Installed
		if version == "" {
			version = observed[spec.id].Version
		}
		entry := dependencyIntegrity{ID: spec.id, Version: version, VersionCheck: integrityResult(expected.Version, version)}
		// Avoid scanning unspecified binaries. The explicit baseline defines
		// which hashes should be checked and keeps the scan bounded.
		if !Sim && expected.SHA256 != "" {
			if path, err := exec.LookPath(spec.executable); err == nil {
				entry.SHA256, _ = dependencyDigest(path)
			}
		}
		entry.HashCheck = integrityResult(expected.SHA256, entry.SHA256)
		results = append(results, entry)
	}
	return results, nil
}
