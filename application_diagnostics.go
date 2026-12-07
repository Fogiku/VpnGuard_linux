package main

import "time"

type applicationSummary struct {
	SchemaVersion int            `json:"schemaVersion"`
	Simulation    bool           `json:"simulation"`
	Suspected     int            `json:"suspectedEndpoints"`
	Confirmed     int            `json:"confirmedReserves"`
	Samples       int            `json:"retainedSamples"`
	Sources       map[string]int `json:"sources"`
	Causes        map[string]int `json:"causes"`
}

func summarizeApplications(now time.Time) applicationSummary {
	summary := applicationSummary{SchemaVersion: 1, Simulation: Sim,
		Suspected: len(liveApplicationSignals(now)), Sources: map[string]int{}, Causes: map[string]int{}}
	for _, row := range applicationEvidenceView() {
		summary.Samples += row.Samples
		if row.At > now.Unix() || now.Sub(time.Unix(row.At, 0)) >= applicationEvidenceTTL {
			continue
		}
		if row.Active {
			summary.Confirmed++
		}
		switch row.Source {
		case "zapret2", "quic", "dns-udp", "https":
			summary.Sources[row.Source]++
		default:
			summary.Sources["other"]++
		}
		switch row.Cause {
		case "http-451", "connect", "tls", "timeout", "dns-error", "responding", "http-other":
			summary.Causes[row.Cause]++
		default:
			summary.Causes["other"]++
		}
	}
	return summary
}
