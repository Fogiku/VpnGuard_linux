package main

import (
	"slices"
	"strings"
	"time"
	"vpnguard/internal/flowml"
)

// RAM only. Keep the first usable trace OR an explicit service label.
// A generic observation must never extend the life of a previous label.
type behaviorEvidence struct {
	scope    string
	key      dpiRowKey
	at       time.Time
	label    string
	trace    flowml.Features
	conflict bool
}

type behaviorStats struct {
	added, joined, conflicts, queries   int
	insufficient, unfamiliar, ambiguous int
}

func (l *behaviorLearner) processBatch(batch []behaviorInput, now time.Time, result *behaviorView) behaviorStats {
	if l.recent == nil {
		l.recent = make(map[string]behaviorEvidence)
	}
	for id, prev := range l.recent {
		if prev.at.After(now) || now.Sub(prev.at) >= dpiRouteTTL {
			delete(l.recent, id)
		}
	}

	result.manual = map[string]manualDecision{}
	var stats behaviorStats
	type candidate struct {
		example flowml.Example
		joined  bool
		guess   flowml.Assessment
	}
	var training []candidate
	failed := map[mlClass]bool{}
	var queries []behaviorInput
	for _, b := range batch {
		e := b.example
		id := e.Generation
		if d, ok := l.manual[id]; ok {
			if d.Scope == e.Scope {
				result.manual[b.generation] = d
			}
			continue
		}
		if e.Label != "" && b.handshakeApp != "" && !strings.EqualFold(b.handshakeApp, e.Label) {
			failed[mlClass{e.Scope, e.Label}] = true
			delete(l.recent, id)
			stats.conflicts++
			continue
		}
		prev, ok := l.recent[id]
		if ok && (prev.scope != e.Scope || prev.key != b.key || b.at.Before(prev.at)) {
			delete(l.recent, id)
			ok = false
		}
		if ok && prev.conflict {
			stats.conflicts++
			continue
		}
		hasTrace := e.Features.Valid()
		next := behaviorEvidence{scope: e.Scope, key: b.key, at: b.at, label: e.Label}
		switch {
		case e.Label != "":
			// A later explicit contradiction also invalidates a saved vote.
			old := slices.IndexFunc(l.model, func(p flowml.Example) bool { return p.Generation == id })
			if (ok && prev.label != "" && prev.label != e.Label) || (old >= 0 && l.model[old].Scope == e.Scope && l.model[old].Label != e.Label) {
				if ok && prev.label != "" {
					failed[mlClass{e.Scope, prev.label}] = true
				}
				if old >= 0 {
					failed[mlClass{e.Scope, l.model[old].Label}] = true
					l.model = slices.Delete(l.model, old, old+1)
					l.dirty, l.savedAt = true, 0
				}
				failed[mlClass{e.Scope, e.Label}] = true
				next.conflict = true
				stats.conflicts++
			} else if old < 0 {
				if !hasTrace && ok && prev.trace.Valid() {
					e.Features = prev.trace
					// Keep At as the time this example became complete.
				}
				if e.Features.Valid() {
					training = append(training, candidate{example: e, joined: !hasTrace})
				}
			}
		case ok && prev.label != "":
			result.previous[b.generation] = prev.label
			if hasTrace && !slices.ContainsFunc(l.model, func(p flowml.Example) bool { return p.Generation == id }) {
				e.Label = prev.label
				training = append(training, candidate{example: e, joined: true})
			}
			continue
		case hasTrace:
			queries = append(queries, b)
			if ok {
				continue
			}
			next.trace = e.Features
		default:
			continue
		}
		if ok || len(l.recent) < maxFlowRows {
			l.recent[id] = next
		}
	}

	// Score all new labels against the same pre-training model. A row
	// earlier in the capture cannot make a later comparison look better.
	for i, c := range training {
		e := c.example
		training[i].guess = l.model.Assess(e.Scope, e.Generation, e.Features)
	}
	for _, c := range training {
		if !l.model.Learn(c.example) {
			continue
		}
		stats.added++
		if c.joined {
			stats.joined++
		}
		l.dirty = true
		if c.guess.Label != "" {
			l.checked++
			if c.guess.Label == c.example.Label {
				l.matched++
				if c.guess.Strong {
					l.recordValidation(c.example)
				}
			} else {
				failed[mlClass{c.example.Scope, c.guess.Label}] = true
				failed[mlClass{c.example.Scope, c.example.Label}] = true
			}
		}
	}
	result.validated = l.validationCounts(now, failed)
	result.strong = map[string]mlClass{}
	stats.queries = len(queries)
	for _, b := range queries {
		e := b.example
		a := l.model.Assess(e.Scope, e.Generation, e.Features)
		switch a.Decision {
		case flowml.InsufficientData:
			stats.insufficient++
		case flowml.Unfamiliar:
			stats.unfamiliar++
		case flowml.Ambiguous:
			stats.ambiguous++
		case flowml.Accepted:
			result.predictions[b.generation] = a.Label
			if a.Strong {
				result.strong[b.generation] = mlClass{e.Scope, a.Label}
			}
		}
	}
	return stats
}
