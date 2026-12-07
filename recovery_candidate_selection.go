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
func selectApplicationCandidate(req RecoveryApplicationSearchRequest, saved []zStrategy, prior applicationSearchRecord, now int64, active string, shared ...map[string]applicationStrategyResult) (zStrategy, bool) {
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
	var best zStrategy
	highest := -1.0
	for _, candidate := range candidates {
		tokens, err := scopedZapretTokens(req.Target, candidate.Args)
		if err != nil || seen[tokens] || tokens == activeTokens {
			continue
		}
		seen[tokens] = true
		key, family := draftHash(tokens), zapretMechanism(tokens)
		entry := prior.Trials[family]
		if entry.Attempts == 0 {
			entry = prior.Trials[key] // Older releases stored exact endpoint revisions.
		}
		if entry.At <= now && now-entry.At < int64((24*time.Hour)/time.Second) &&
			entry.Attempts > 0 && entry.Attempts == entry.Failed {
			continue
		}
		if (key == prior.Strategy || family == prior.Family) && now-prior.At < int64((30*time.Minute)/time.Second) {
			continue
		}
		var cross applicationStrategyResult
		if len(shared) > 0 {
			cross = shared[0][family]
		}
		// Prefer recent positive results and give fresh candidates a neutral
		// starting probability. Separate IPs influence rank only.
		score := (2.0 + 2*float64(entry.Passed) + float64(cross.Passed)) /
			(4.0 + 2*float64(entry.Attempts) + float64(cross.Attempts))
		if score > highest {
			best, highest = candidate, score
		}
	}
	return best, highest >= 0
}

func recoveryFamilyExperience(history map[string]applicationSearchRecord, familyContext, current string, now time.Time) map[string]applicationStrategyResult {
	shared := make(map[string]applicationStrategyResult)
	if familyContext == "" {
		return shared
	}
	for key, row := range history {
		if key == current || row.FamilyContext != familyContext {
			continue
		}
		for family, trial := range row.Trials {
			at := time.Unix(trial.At, 0)
			if at.After(now) || now.Sub(at) > 7*24*time.Hour {
				continue
			}
			old := shared[family]
			old.Attempts += trial.Attempts
			old.Passed += trial.Passed
			old.Failed += trial.Failed
			shared[family] = old
		}
	}
	return shared
}

func appProfileTargets(profiles []zapretApplicationProfile) []RecoveryProbeTarget {
	targets := make([]RecoveryProbeTarget, 0, len(profiles))
	for _, p := range profiles {
		targets = append(targets, p.Target)
	}
	return targets
}
