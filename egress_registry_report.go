package main

import "time"

// Inventory and runtime evidence are deliberately separate. An installed
// executable does not prove that the configured tunnel can pass traffic.
func readEgressRegistry() (map[string]any, error) {
	report, err := readDependencyReport()
	if err != nil {
		return nil, err
	}
	components := make(map[string]dependencyStatus, len(report.Components))
	for _, item := range report.Components {
		components[item.ID] = item
	}

	page := buildPageState("routes", 0, "")
	routes := page["routes"].(map[string]any)
	exits := routes["exits"].([]map[string]any)
	for _, exit := range exits {
		descriptor := exit["provider"].(EgressDescriptor)
		required := make([]dependencyStatus, 0, len(descriptor.Dependencies))
		for _, id := range descriptor.Dependencies {
			required = append(required, components[id])
		}
		exit["dependencies"] = required
	}
	samples, _ := recentEgressSamples()
	return map[string]any{
		"schemaVersion": 1, "simulation": report.Simulation, "providers": exits,
		"reachability": compareEgressReachability(samples, time.Now().Unix()),
	}, nil
}
