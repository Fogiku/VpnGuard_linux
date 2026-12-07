package main

import (
	"cmp"
	"slices"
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
	reserves := policy.reserves()
	candidates := make([]egressRecommendation, 0, 1+len(reserves))
	stamp, oldest := now.Unix(), now.Add(-egressSampleMaxAge).Unix()
	for i := -1; i < len(reserves); i++ {
		exit := id
		if i >= 0 {
			exit = reserves[i]
			if exit == id || slices.Contains(reserves[:i], exit) {
				continue
			}
		}
		iface := interfaces[exit]
		if exit == "" || exit == "block" || !available[exit].up || iface == "" {
			continue
		}
		var sample *qualityResult
		for i := range samples {
			row := &samples[i]
			if row.ID == exit && row.Iface == iface && row.Target == target && (sample == nil || sample.At < row.At) {
				sample = row
			}
		}
		if sample == nil || sample.Loss == nil || sample.RTT == nil || sample.Received == 0 || sample.Error != "" ||
			sample.At > stamp || sample.At < oldest {
			continue
		}
		candidates = append(candidates, egressRecommendation{exit, sample.At, *sample.Loss, *sample.RTT})
	}
	slices.SortStableFunc(candidates, func(a, b egressRecommendation) int {
		if a.Loss != b.Loss {
			return cmp.Compare(a.Loss, b.Loss)
		}
		return cmp.Compare(a.RTT, b.RTT)
	})
	return candidates
}

func recentEgressSamples() (latest, previous []qualityResult) {
	networkTelemetry.Lock()
	defer networkTelemetry.Unlock()
	return slices.Clone(networkTelemetry.Quality), slices.Clone(networkTelemetry.Previous)
}

type adaptiveController struct {
	global     *GlobalEgressPolicy
	geo        map[string]geoProof
	available  egressSnapshot
	interfaces map[string]string
	samples    []qualityResult
	previous   []qualityResult
	target     string
	now        time.Time
	act        bool
}

func newAdaptiveController(available egressSnapshot, interfaces map[string]string, act bool) adaptiveController {
	controller := adaptiveController{available: available, interfaces: interfaces, act: act, now: time.Now(), target: cfg("net.qualityIP", "1.1.1.1")}
	if act && cfgBool("net.qualityEnabled", true) {
		controller.samples, controller.previous = recentEgressSamples()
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
	if id == globalEgressID {
		return c.chooseGlobal()
	}
	if c.global.strictGeo() && id != "block" {
		policy.IfDown = "block"
		return chooseExit(id, policy, func(key string) (egressStatus, bool) {
			status, ok := c.available.lookup(key)
			proof, verified := c.geo[key]
			status.up = status.up && verified && proof.Iface == c.interfaces[key]
			return status, ok
		})
	}
	current, state, why := chooseExit(id, policy, c.available.lookup)
	if !c.act || !policy.Adaptive || current == "block" {
		return current, state, why
	}
	ranked := c.ranking(id, policy)
	best := ranked.best()
	if best == nil || best.Exit == current {
		return current, state, why
	}
	previous := rankedEgress(id, policy, c.available, c.interfaces, c.previous, c.target, c.now)
	oldBest := previous.best()
	if oldBest == nil || oldBest.Exit != best.Exit || oldBest.SampledAt >= best.SampledAt ||
		!ranked.improves(current, *best) || !previous.improves(current, *oldBest) {
		return current, state, why
	}
	return best.Exit, state, "по двум сериям ICMP → " + c.available[best.Exit].name
}

func (r egressRanking) improves(current string, best egressRecommendation) bool {
	for _, base := range r {
		if base.Exit == current {
			// Prioritize packet loss; ignore small RTT fluctuations.
			return base.Loss-best.Loss >= 2 ||
				(base.Loss == best.Loss && base.RTT-best.RTT >= 10 && best.RTT <= base.RTT*0.85)
		}
	}
	return false
}

func refreshAdaptiveRoutes() {
	if !cfgBool("net.pinFlows", false) {
		return
	}
	rtMu.Lock()
	enabled := hasAdaptivePolicy(rt.Policy) || rt.Global.usesMetrics() || rt.Global != nil && rt.Global.Mode == "adaptive"
	rtMu.Unlock()
	if enabled {
		applySoonWithHistory("обновлены замеры выходов", false)
	}
}
