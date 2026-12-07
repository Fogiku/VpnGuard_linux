package main

import (
	"time"
)

func diagnosisCandidateSteps(diagnosis, transport string) [][]string {
	switch {
	case transport == "quic":
		return [][]string{{"quic_initial"}, {"fakedsplit", "quic_initial"}}
	case diagnosis == "tls-name-selective":
		return [][]string{{"hostfakesplit"}, {"multisplit"}, {"fake", "multisplit"}}
	case diagnosis == "tls-path-selective" || diagnosis == "tls-timeout":
		return [][]string{{"multidisorder"}, {"fakedsplit"}, {"fake", "multisplit"}}
	case diagnosis == "tcp-path-selective" || diagnosis == "tcp-reset-on-path":
		return [][]string{{"fakedsplit"}, {"multidisorder"}}
	default:
		return [][]string{{"multisplit"}, {"fakedsplit"}}
	}
}

// Deduplicate the exact per-transport actions. The TLS part of a profile
// cannot make an otherwise identical QUIC candidate a new experiment.
func selectApplicationCandidate(req RecoveryApplicationSearchRequest, saved []zStrategy, prior applicationSearchRecord, now int64, active string) (zStrategy, bool) {
	var candidates []zStrategy
	for _, steps := range diagnosisCandidateSteps(req.Diagnosis, req.Target.Transport) {
		if args, err := compileDraftSteps(steps); err == nil {
			candidates = append(candidates, zStrategy{Args: args})
		}
	}
	if req.Target.Transport == "quic" {
		for _, option := range udpOptions {
			recipe := referenceRecipe
			recipe[3] = option
			candidates = append(candidates, recipe.profile())
		}
	}
	candidates = append(candidates, searchCatalog(saved)...)
	activeTokens, _ := scopedZapretTokens(req.Target, active)
	seen := map[string]bool{}
	for _, candidate := range candidates {
		tokens, err := scopedZapretTokens(req.Target, candidate.Args)
		if err != nil || seen[tokens] || tokens == activeTokens {
			continue
		}
		seen[tokens] = true
		key := draftHash(tokens)
		entry := prior.Trials[key]
		if entry.At <= now && now-entry.At < int64((24*time.Hour)/time.Second) &&
			entry.Attempts > 0 && entry.Attempts == entry.Failed {
			continue
		}
		if key == prior.Strategy && now-prior.At < int64((30*time.Minute)/time.Second) {
			continue
		}
		return candidate, true
	}
	return zStrategy{}, false
}

func appProfileTargets(profiles []zapretApplicationProfile) []RecoveryProbeTarget {
	targets := make([]RecoveryProbeTarget, 0, len(profiles))
	for _, p := range profiles {
		targets = append(targets, p.Target)
	}
	return targets
}
