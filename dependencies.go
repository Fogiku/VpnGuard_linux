package main

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

type aptPackagePolicy struct {
	Installed string
	Candidate string
}

var debianVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+:~\-]*$`)

func readAPTPolicy(sys Sys, pkg string) (aptPackagePolicy, bool) {
	var result aptPackagePolicy
	out, code := sys.Run(10*time.Second, "", "env", "LC_ALL=C", "apt-cache", "policy", pkg)
	if code != 0 {
		return result, false
	}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if !debianVersion.MatchString(value) {
			continue
		}
		switch key {
		case "Installed":
			result.Installed = value
		case "Candidate":
			result.Candidate = value
		}
	}
	return result, true
}

type dependencyStatus struct {
	ID        string `json:"id"`
	Version   string `json:"version,omitempty"`
	Installed string `json:"installed,omitempty"`
	Candidate string `json:"candidate,omitempty"`
	State     string `json:"state"`
	Update    string `json:"update"`
}

type dependencyReport struct {
	SchemaVersion int                `json:"schemaVersion"`
	Simulation    bool               `json:"simulation"`
	Components    []dependencyStatus `json:"components"`
}

var dependencyScanMu sync.Mutex
var wireGuardVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
var ndpiRuntimeVersion = regexp.MustCompile(`(?m)^extcap \{version=([0-9]+\.[0-9]+\.[0-9]+)\}\r?$`)

func probeNDPIVersion(sys Sys) string {
	out, code := sys.Run(5*time.Second, "", "ndpiReader", "--extcap-version")
	if v := ndpiRuntimeVersion.FindStringSubmatch(out); (code == 0 || code == 1) && len(v) == 2 {
		return v[1]
	}
	return ""
}

func readDependencyReport() (dependencyReport, error) {
	report := dependencyReport{SchemaVersion: 1, Simulation: Sim}
	wg := dependencyStatus{ID: "wireguard-tools", State: "unknown", Update: "system"}
	ndpi := dependencyStatus{ID: "libndpi-bin", State: "unknown", Update: "managed-apt"}
	if !Sim {
		if !dependencyScanMu.TryLock() {
			return report, fmt.Errorf("проверка зависимостей уже выполняется")
		}
		defer dependencyScanMu.Unlock()

		out, code := S.Run(5*time.Second, "", "wg", "--version")
		if words := strings.Fields(out); code == 0 && len(words) >= 2 && words[0] == "wireguard-tools" && wireGuardVersion.MatchString(words[1]) {
			wg.Version, wg.State = words[1], "detected"
		}
		if pkg, ok := readAPTPolicy(S, wg.ID); ok {
			wg.Installed, wg.Candidate = pkg.Installed, pkg.Candidate
		}
		ndpi.Version = probeNDPIVersion(S)
		if pkg, ok := readAPTPolicy(S, ndpi.ID); ok {
			ndpi.Installed, ndpi.Candidate = pkg.Installed, pkg.Candidate
		}
		switch {
		case ndpi.Version == "4.2.0":
			ndpi.State = "compatible"
		case ndpi.Installed != "" || ndpi.Version != "":
			ndpi.State = "incompatible"
		}
	}
	report.Components = []dependencyStatus{wg, ndpi}
	return report, nil
}
