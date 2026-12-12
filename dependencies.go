package main

import (
	"fmt"
	"os/exec"
	"regexp"
	"sort"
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
	ID        string   `json:"id"`
	Version   string   `json:"version,omitempty"`
	Installed string   `json:"installed,omitempty"`
	Candidate string   `json:"candidate,omitempty"`
	State     string   `json:"state"`
	Update    string   `json:"update"`
	UsedBy    []string `json:"usedBy,omitempty"`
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

type runtimeComponent struct {
	id, executable string
	apt            bool
	update         string
}

var runtimeComponents = []runtimeComponent{
	{"iproute2", "ip", true, "system"},
	{"nftables", "nft", true, "system"},
	{"conntrack", "conntrack", true, "system"},
	{"iputils-ping", "ping", true, "system"},
	{"wireguard-tools", "wg", true, "system"},
	{"openvpn", "openvpn", true, "system"},
	{"sstp-client", "sstpc", true, "system"},
	{"amneziawg-tools", "awg", true, "system"},
	{"meduzavpn", "meduzavpn", true, "provider"},
	{"nfqws2", "/opt/zapret2/nfq2/nfqws2", false, "provider"},
	{"olcrtc", "/usr/local/bin/olcrtc", false, "provider"},
	{"tun2socks", "/usr/local/bin/tun2socks", false, "provider"},
	{"whitelist-bypass", "/usr/local/libexec/vpnguard-telemost-creator", false, "provider"},
	{"libndpi-bin", "ndpiReader", true, "managed-apt"},
	{"ollama", "ollama", false, "provider"},
	{"curl", "curl", true, "system"},
	{"python3", "python3", true, "system"},
	{"systemd", "systemctl", true, "system"},
	{"apt", "apt-get", true, "system"},
	{"dpkg", "dpkg", true, "system"},
	{"util-linux", "unshare", true, "system"},
}

func runtimePackagePolicies(sys Sys, names []string) map[string]aptPackagePolicy {
	out, code := sys.Run(10*time.Second, "", "env", append([]string{"LC_ALL=C", "apt-cache", "policy"}, names...)...)
	result := make(map[string]aptPackagePolicy, len(names))
	if code != 0 {
		return result
	}
	var current string
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			current = strings.TrimSuffix(line, ":")
			continue
		}
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		value = strings.TrimSpace(value)
		if current == "" || !ok || !debianVersion.MatchString(value) {
			continue
		}
		policy := result[current]
		switch key {
		case "Installed":
			policy.Installed = value
		case "Candidate":
			policy.Candidate = value
		default:
			continue
		}
		result[current] = policy
	}
	return result
}

func readDependencyReport() (dependencyReport, error) {
	report := dependencyReport{SchemaVersion: 2, Simulation: Sim, Components: []dependencyStatus{}}
	consumers := make(map[string][]string)
	for _, provider := range egressProviders() {
		if provider.Exit() == nil {
			continue
		}
		for _, dep := range egressDescriptor(provider).Dependencies {
			consumers[dep] = append(consumers[dep], provider.ID())
		}
	}

	if wgEnabled() {
		consumers["wireguard-tools"] = append(consumers["wireguard-tools"], "wg")
	}
	components := make([]runtimeComponent, 0, len(runtimeComponents))
	for _, spec := range runtimeComponents {
		switch spec.id {
		case "wireguard-tools", "amneziawg-tools", "meduzavpn", "nfqws2", "openvpn", "sstp-client":
			if len(consumers[spec.id]) == 0 {
				continue
			}
		case "olcrtc", "tun2socks":
			if !familyEnabled("olc") && len(consumers[spec.id]) == 0 {
				continue
			}
		case "whitelist-bypass":
			if !cfgBool("modules.telemost", true) {
				continue
			}
		}
		components = append(components, spec)
	}
	var policies map[string]aptPackagePolicy
	if !Sim {
		if !dependencyScanMu.TryLock() {
			return report, fmt.Errorf("проверка зависимостей уже выполняется")
		}
		defer dependencyScanMu.Unlock()

		var names []string
		for _, spec := range components {
			if spec.apt {
				names = append(names, spec.id)
			}
		}
		policies = runtimePackagePolicies(S, names)
	}
	for _, spec := range components {
		pkg := policies[spec.id]
		d := dependencyStatus{ID: spec.id, Installed: pkg.Installed, Candidate: pkg.Candidate,
			State: "unknown", Update: spec.update, UsedBy: consumers[spec.id]}
		if !Sim {
			d.State = "missing"
			if _, err := exec.LookPath(spec.executable); err == nil {
				d.State = "detected"
			}
			switch spec.id {
			case "wireguard-tools":
				out, code := S.Run(5*time.Second, "", "wg", "--version")
				if words := strings.Fields(out); code == 0 && len(words) >= 2 && words[0] == "wireguard-tools" && wireGuardVersion.MatchString(words[1]) {
					d.Version, d.State = words[1], "detected"
				}
			case "libndpi-bin":
				d.Version = probeNDPIVersion(S)
				if d.Version == "4.2.0" {
					d.State = "compatible"
				} else if d.Version != "" || d.Installed != "" {
					d.State = "incompatible"
				}
			}
		}
		report.Components = append(report.Components, d)
		delete(consumers, spec.id)
	}
	// A new adapter can declare a prerequisite before a dedicated scanner
	// exists. Expose that dependency as unknown instead of omitting it.
	var unknown []string
	for id := range consumers {
		unknown = append(unknown, id)
	}
	sort.Strings(unknown)
	for _, id := range unknown {
		report.Components = append(report.Components, dependencyStatus{ID: id, State: "unknown", Update: "provider", UsedBy: consumers[id]})
	}
	return report, nil
}
