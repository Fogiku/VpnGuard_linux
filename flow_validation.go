package main

import (
	"slices"
	"time"
	"vpnguard/internal/flowml"
)

const mlConfirmations = 3

type mlClass struct{ scope, label string }
type mlProof struct {
	generation string
	at         int64
}

// Validation uses only real, previously unseen labels scored before learning.
// Keep this gate in memory and separate from endpoint agreement.
func (l *behaviorLearner) recordValidation(e flowml.Example) {
	if l.validation == nil {
		l.validation = map[mlClass][]mlProof{}
	}
	k := mlClass{e.Scope, e.Label}
	proofs := l.validation[k]
	for _, p := range proofs {
		if p.generation == e.Generation {
			return
		}
	}
	if len(proofs) == mlConfirmations {
		proofs = proofs[1:]
	}
	l.validation[k] = append(proofs, mlProof{e.Generation, e.At})
}

func (l *behaviorLearner) validationCounts(now time.Time, failed map[mlClass]bool) map[mlClass]int {
	counts := map[mlClass]int{}
	if len(l.validation) == 0 {
		return counts
	}
	present := make(map[string]bool, len(l.model))
	for _, e := range l.model {
		present[e.Generation] = true
	}
	for k, v := range l.validation {
		// A mistake invalidates every success for the class in this batch,
		// independent of arrival order.
		v = slices.DeleteFunc(v, func(p mlProof) bool {
			return failed[k] || !present[p.generation] || p.at <= now.Add(-24*time.Hour).Unix() || p.at > now.Unix()
		})
		if len(v) == 0 {
			delete(l.validation, k)
			continue
		}
		l.validation[k] = v
		counts[k] = len(v)
	}
	return counts
}
