package main

import (
	"slices"
	"time"
)

type egressCompatibility struct {
	State  string   `json:"state"`
	Issues []string `json:"issues,omitempty"`
}

func checkEgressCompatibility(dependencies []dependencyStatus, integrity map[string]dependencyIntegrity, versions map[string]string) egressCompatibility {
	result := egressCompatibility{State: "compatible"}
	if len(dependencies) == 0 {
		result.State = "unknown"
	}
	for _, d := range dependencies {
		var reason string
		baseline := integrity[d.ID]
		expected := versions[d.ID]
		switch {
		case d.State == "missing":
			reason = "missing"
		case d.State == "incompatible" || expected != "" && d.Version != "" && d.Version != expected:
			reason = "incompatible-version"
		case baseline.VersionCheck == "mismatch" || baseline.HashCheck == "mismatch":
			reason = "integrity-mismatch"
		case d.State == "unknown" || expected != "" && d.Version == "" ||
			baseline.VersionCheck == "unavailable" || baseline.HashCheck == "unavailable":
			if result.State != "incompatible" {
				result.State = "unknown"
			}
			result.Issues = append(result.Issues, d.ID+":unverified")
			continue
		default:
			continue
		}
		result.State = "incompatible"
		result.Issues = append(result.Issues, d.ID+":"+reason)
	}
	return result
}

// Runtime readiness remains separate from dependency and transport compatibility.
func readEgressRegistry() (map[string]any, error) {
	report, err := readDependencyReport()
	if err != nil {
		return nil, err
	}
	integrity, err := checkDependencyIntegrity(report)
	if err != nil {
		return nil, err
	}
	components := make(map[string]dependencyStatus, len(report.Components))
	for _, item := range report.Components {
		components[item.ID] = item
	}
	verified := make(map[string]dependencyIntegrity, len(integrity))
	for _, item := range integrity {
		verified[item.ID] = item
	}

	page := buildPageState("routes", 0, "")
	routes := page["routes"].(map[string]any)
	exits := routes["exits"].([]map[string]any)
	for _, exit := range exits {
		descriptor := exit["provider"].(EgressDescriptor)
		required := make([]dependencyStatus, 0, len(descriptor.Dependencies))
		for _, id := range descriptor.Dependencies {
			item, found := components[id]
			if !found {
				item = dependencyStatus{ID: id, State: "unknown"}
			}
			required = append(required, item)
		}
		var versions map[string]string
		provider := findEgress(exit["id"].(string))
		if adapter, ok := provider.(EgressVersionRequirements); ok {
			versions = adapter.RequiredEgressVersions()
		}
		capabilities := exit["capabilities"].(egressCapabilities)
		exit["dependencies"] = required
		exit["compatibility"] = checkEgressCompatibility(required, verified, versions)
		exit["transportCompatibility"] = map[string]bool{
			"ipv4-tcp":  slices.Contains(capabilities.Transports, "tcp"),
			"ipv4-udp":  slices.Contains(capabilities.Transports, "udp"),
			"ipv4-icmp": slices.Contains(capabilities.Transports, "icmp"),
			"ipv6":      capabilities.IPv6 != "blocked",
		}
	}
	now := time.Now().Unix()
	samples, _ := recentEgressSamples()
	classifierDependencies := []dependencyStatus{components["libndpi-bin"], components["python3"], components["conntrack"]}
	return map[string]any{
		"schemaVersion": 1, "simulation": report.Simulation, "providers": exits,
		"reachability": compareEgressReachability(samples, now), "diagnostics": recentPathDiagnostics(now),
		"governor": currentResourceBudget(), "dpiRouting": map[string]any{
			"enabled": dpiRoutingEnabled(), "dependencies": classifierDependencies,
			"compatibility": checkEgressCompatibility(classifierDependencies, verified, map[string]string{"libndpi-bin": "4.2.0"}),
		},
	}, nil
}
