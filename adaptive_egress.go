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
	return rankedEgress(id, policy, available, interfaces, samples, target, now).best()
}

type egressRanking []egressRecommendation

func (r egressRanking) best() *egressRecommendation {
	if len(r) < 2 {
		return nil
	}
	return &r[0]
}

func rankedEgress(id string, policy ExitPolicy, available egressSnapshot, interfaces map[string]string, samples []qualityResult, target string, now time.Time) egressRanking {
	// IfDown is an emergency action and is never ranked.
	allowed := append([]string{id}, policy.reserves()...)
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
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Loss != b.Loss {
			return a.Loss < b.Loss
		}
		return a.RTT < b.RTT
	})
	return candidates
}

func recentEgressSamples() []qualityResult {
	networkTelemetry.Lock()
	defer networkTelemetry.Unlock()
	return slices.Clone(networkTelemetry.Quality)
}

type adaptiveController struct {
	available  egressSnapshot
	interfaces map[string]string
	samples    []qualityResult
	target     string
	now        time.Time
	act        bool
}

func newAdaptiveController(available egressSnapshot, interfaces map[string]string, act bool) adaptiveController {
	controller := adaptiveController{available: available, interfaces: interfaces, act: act, now: time.Now(), target: cfg("net.qualityIP", "1.1.1.1")}
	if act && cfgBool("net.qualityEnabled", true) {
		controller.samples = recentEgressSamples()
	}
	return controller
}

func hasAdaptivePolicy(policies map[string]ExitPolicy) bool {
	for _, policy := range policies {
		if policy.Adaptive {
			return true
		}
	}
	return false
}

func (c adaptiveController) ranking(id string, policy ExitPolicy) egressRanking {
	return rankedEgress(id, policy, c.available, c.interfaces, c.samples, c.target, c.now)
}

func (c adaptiveController) choose(id string, policy ExitPolicy) (string, string, string) {
	current, state, why := chooseExit(id, policy, c.available.lookup)
	if !c.act || !policy.Adaptive || current == "block" {
		return current, state, why
	}
	ranked := c.ranking(id, policy)
	best := ranked.best()
	if best == nil || best.Exit == current {
		return current, state, why
	}
	for _, base := range ranked {
		if base.Exit != current {
			continue
		}
		// Avoid switches on small RTT fluctuations, and always prioritize
		// packet loss over latency. Both observations are required.
		if base.Loss-best.Loss >= 2 || (base.Loss == best.Loss && base.RTT-best.RTT >= 10 && best.RTT <= base.RTT*0.85) {
			return best.Exit, state, "по замерам ICMP → " + c.available[best.Exit].name
		}
	}
	return current, state, why
}

func refreshAdaptiveRoutes() {
	if !cfgBool("net.pinFlows", false) {
		return
	}
	rtMu.Lock()
	enabled := hasAdaptivePolicy(rt.Policy)
	rtMu.Unlock()
	if enabled {
		applySoon("обновлены замеры выходов")
	}
}
