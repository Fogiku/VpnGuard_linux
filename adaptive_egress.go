package main

import (
	"slices"
	"sort"
	"time"
)

const egressSampleMaxAge = 2 * time.Minute

type egressRecommendation struct {
	Exit      string  `json:"exit"`
	SampledAt int64   `json:"sampledAt"`
	Loss      float64 `json:"lossPct"`
	RTT       float64 `json:"rttMs"`
}

// Recommendations compare observed paths only within the configured policy.
// ICMP scores have meaning only for the same target and registered interface.
func recommendEgress(id string, policy ExitPolicy, available egressSnapshot, interfaces map[string]string, samples []qualityResult, target string, now time.Time) *egressRecommendation {
	// IfDown is an emergency action. Only an explicit reserve is eligible for
	// promotion by a quality recommendation while the primary is healthy.
	allowed := []string{id, policy.Reserve}
	candidates := make([]egressRecommendation, 0, len(allowed))
	seen := map[string]bool{}
	for _, exit := range allowed {
		if exit == "" || exit == "block" || seen[exit] || !available[exit].up || interfaces[exit] == "" {
			continue
		}
		seen[exit] = true
		var newest *qualityResult
		for i := range samples {
			s := &samples[i]
			if s.ID == exit && s.Iface == interfaces[exit] && s.Target == target && (newest == nil || newest.At < s.At) {
				newest = s
			}
		}
		if newest == nil || newest.Loss == nil || newest.RTT == nil || newest.Received == 0 || newest.Error != "" ||
			newest.At > now.Unix() || newest.At < now.Add(-egressSampleMaxAge).Unix() {
			continue
		}
		candidates = append(candidates, egressRecommendation{exit, newest.At, *newest.Loss, *newest.RTT})
	}
	if len(candidates) < 2 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Loss != b.Loss {
			return a.Loss < b.Loss
		}
		return a.RTT < b.RTT
	})
	return &candidates[0]
}

func recentEgressSamples() []qualityResult {
	networkTelemetry.Lock()
	defer networkTelemetry.Unlock()
	return slices.Clone(networkTelemetry.Quality)
}
