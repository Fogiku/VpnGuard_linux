package main

import (
	"fmt"
	"strings"
	"time"
)

// Only the policy transaction sees these identities. Never reconstruct
// candidates from the history file or DNS guesses.
type dpiCorrection struct {
	Until    int64           `json:"until"`
	MAC      string          `json:"mac,omitempty"`
	Services map[string]bool `json:"services"`
}

func (r *policyFlowRequest) addDPICorrections(plan compiledRoutes, m Routes, zones []IngressZone, owners map[string]string, view *flowModule, now time.Time) {
	samples := verifiedDPISamples(view.rows, view.snapshotLabels(), owners, now)
	if len(samples) == 0 {
		return
	}
	l := &learnedServices
	l.Lock()
	defer l.Unlock()
	if l.dir != DataDir {
		return
	}
	for _, sample := range samples {
		o, k, h := sample.observation, sample.key, sample.hint
		app := dpiServiceName(h.label)
		if o.generation == "" || o.Flow.ConntrackID == nil || *o.Flow.ConntrackID == 0 {
			continue
		}
		profile := lanProfile(m, zones, k.source)
		scope := serviceHash(h.owner, profile)
		var services map[string]bool
		// ML may correct an active UDP fallback only when the operator
		// opted into both features and this exact flow supplied a strong vote.
		if app == "" && k.protocol == "udp" && genericBehaviorLabel(h.label) && behaviorReady() && view.behavior != nil {
			w := l.ml[k]
			if w.until() > now.Unix() && w.class == view.behavior.strong[o.generation] &&
				w.class.scope == mlScope(m, zones, k, h.owner) && w.service == mlService(m, zones, k, w.class.label) && m.Services[w.service].CorrectFallback {
				for _, v := range w.votes {
					if v.generation == serviceHash(o.generation) {
						services = map[string]bool{w.service: true}
						h.expires = time.Unix(min(w.until(), h.expires.Unix()), 0)
						break
					}
				}
			}
		}
		for id, s := range learningRules(m, profile, k.source) {
			key := serviceEndpoint{id, app, k.source, k.destination, k.protocol, k.port, scope}
			if h.ambiguous || !s.CorrectFallback || s.LearnDPI != app || !serviceAllowsPort(s, k) || !l.live[key].After(now) {
				continue
			}
			if services == nil {
				services = map[string]bool{}
			}
			services[id] = true
		}
		if len(services) == 0 {
			continue
		}
		// Same format as flow_identity in deploy/flow_snapshot.py. Only
		// zone zero enters verifiedDPISamples.
		identity := fmt.Sprintf("%s/%s/%d/%s/%d/0/%d", k.protocol, k.source, o.Flow.SourcePort, k.destination, k.port, *o.Flow.ConntrackID)
		candidate := dpiCorrection{Until: h.expires.Unix(), Services: services}
		if lan, ok := strings.CutPrefix(h.owner, "lan:"); ok {
			_, candidate.MAC, _ = strings.Cut(lan, "/")
		}
		if r.DPIFlows == nil {
			r.DPIFlows = map[string]dpiCorrection{}
			r.FallbackRules = plan.fallbackRules
			r.CorrectionRules = plan.correctionRules
		}
		r.DPIFlows[identity] = candidate
	}
}
