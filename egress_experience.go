package main

import (
	"maps"
	"sync"
	"time"
)

const egressExperienceFile = "egress-experience.json"
const maxEgressExperience = 128

type egressExperience struct {
	Observed  uint64 `json:"observed"`
	Ready     uint64 `json:"ready"`
	Sampled   uint64 `json:"sampled"`
	Degraded  uint64 `json:"degraded"`
	NoReply   uint64 `json:"noReply"`
	LastAt    int64  `json:"lastAt"`
	LastState string `json:"lastState"`
}

var providerExperience struct {
	sync.Mutex
	rows map[string]egressExperience
}

func loadEgressExperience() {
	var saved map[string]egressExperience
	if loadJSON(egressExperienceFile, &saved) && len(saved) <= maxEgressExperience {
		providerExperience.rows = saved
	}
}

// ICMP alone cannot attribute a failure to filtering. Report what was
// observed and preserve the distinction between no reply and no test.
func egressObservationState(ready bool, measured *qualityResult) string {
	switch {
	case !ready:
		return "unavailable"
	case measured == nil || measured.Loss == nil || measured.Sent == 0:
		return "unmeasured"
	case measured.Received == 0:
		return "no-reply"
	case *measured.Loss >= 20:
		return "degraded"
	default:
		return "responding"
	}
}

func recordEgressExperience(results []qualityResult, now int64) {
	if !routeAgentRunning {
		return
	}
	latest := make(map[string]*qualityResult, len(results))
	for i := range results {
		latest[results[i].ID] = &results[i]
	}
	providerExperience.Lock()
	defer providerExperience.Unlock()
	if providerExperience.rows == nil {
		providerExperience.rows = make(map[string]egressExperience)
	}
	for _, p := range egressProviders() {
		e := p.Exit()
		if e == nil || e.Block {
			continue
		}
		id := p.ID()
		if _, known := providerExperience.rows[id]; !known && len(providerExperience.rows) >= maxEgressExperience {
			var oldest string
			for key, existing := range providerExperience.rows {
				if oldest == "" || existing.LastAt < providerExperience.rows[oldest].LastAt ||
					(existing.LastAt == providerExperience.rows[oldest].LastAt && key < oldest) {
					oldest = key
				}
			}
			delete(providerExperience.rows, oldest)
		}
		row := providerExperience.rows[id]
		ready := p.Ready()
		row.Observed++
		if ready {
			row.Ready++
		}
		if r := latest[id]; r != nil && r.Loss != nil && r.Sent > 0 {
			row.Sampled++
			switch egressObservationState(true, r) {
			case "no-reply":
				row.NoReply++
			case "degraded":
				row.Degraded++
			}
		}
		row.LastAt = now
		row.LastState = egressObservationState(ready, latest[id])
		providerExperience.rows[id] = row
	}
	if err := saveJSON(egressExperienceFile, providerExperience.rows); err != nil && allow("egress.experience.write", 1, time.Minute) {
		Log("WARN", "История выходов: %v", err)
	}
}

func egressExperienceView() map[string]egressExperience {
	providerExperience.Lock()
	defer providerExperience.Unlock()
	return maps.Clone(providerExperience.rows)
}

type diagnosticEgressV1 struct {
	SchemaVersion    int            `json:"schemaVersion"`
	Simulation       bool           `json:"simulation"`
	States           map[string]int `json:"states"`
	Causes           map[string]int `json:"causes"`
	Standby          map[string]int `json:"standby"`
	Budget           resourceBudget `json:"budget"`
	ActiveOptional   int            `json:"activeOptional"`
	DeferredOptional uint64         `json:"deferredOptional"`
	RecoveryAttempts uint64         `json:"recoveryAttempts"`
}

func summarizeEgress(now int64) diagnosticEgressV1 {
	report := diagnosticEgressV1{SchemaVersion: 1, Simulation: Sim, States: make(map[string]int),
		Causes: make(map[string]int), Standby: make(map[string]int), Budget: currentResourceBudget(),
		RecoveryAttempts: egressRecoveryAttempts.Load()}
	report.ActiveOptional, report.DeferredOptional = optionalWorkTotals()
	for _, row := range egressExperienceView() {
		if age := now - row.LastAt; age > 120 || age < 0 {
			continue
		}
		switch row.LastState {
		case "responding", "unmeasured", "degraded", "unavailable", "no-reply":
			report.States[row.LastState]++
		}
	}
	for _, path := range recentPathDiagnostics(now) {
		report.Causes[path.Cause]++
	}
	rtMu.Lock()
	policy := maps.Clone(rt.Policy)
	rtMu.Unlock()
	for _, p := range egressProviders() {
		if e := p.Exit(); e == nil || e.Block {
			continue
		}
		if policy[p.ID()].Disabled {
			report.Standby["disabled"]++
		} else {
			switch state := egressStandbyState(p, p.Ready()).State; state {
			case "hot", "warm", "cold", "unavailable":
				report.Standby[state]++
			}
		}
	}
	return report
}
