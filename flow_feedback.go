package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
	"vpnguard/internal/flowml"
)

type manualDecision struct {
	Scope string `json:"scope"`
	Label string `json:"label,omitempty"`
	Kind  string `json:"kind"`
	At    int64  `json:"at"`
}

type behaviorStore struct {
	Examples flowml.Model              `json:"examples"`
	Manual   map[string]manualDecision `json:"manual,omitempty"`
}

func (l *behaviorLearner) restore() {
	var saved behaviorStore
	if !loadJSON(behaviorFile, &saved) {
		// Releases through 1.9.159 stored a bare array of eight-packet examples.
		saved = behaviorStore{}
		if !loadJSON(behaviorFile, &saved.Examples) {
			return
		}
	}
	if len(saved.Examples) > flowml.MaxExamples || len(saved.Manual) > flowml.MaxExamples {
		return
	}
	l.manual = map[string]manualDecision{}
	for g, d := range saved.Manual {
		if len(g) == 32 && len(d.Scope) == 32 && (d.Label == "" || slices.Contains(dpiServiceNames, d.Label)) {
			l.manual[g] = d
		}
	}
	// Linear restore even for a full model. Untrusted files must not create
	// duplicate generations or evade the per-class quota.
	counts := map[mlClass]int{}
	seen := map[string]bool{}
	for _, e := range saved.Examples {
		k := mlClass{e.Scope, e.Label}
		if len(e.Generation) != 32 || len(e.Scope) != 32 || !slices.Contains(dpiServiceNames, e.Label) || !e.Features.Valid() || seen[e.Generation] || counts[k] >= flowml.MaxPerClass {
			continue
		}
		if d, ok := l.manual[e.Generation]; ok && (d.Label != e.Label || d.Scope != e.Scope) {
			continue
		}
		l.model = append(l.model, e)
		seen[e.Generation] = true
		counts[k]++
	}
}

type reviewSample struct {
	example          flowml.Example
	client, protocol string
	guess            string
	expires          time.Time
}

// A short-lived token refers to one immutable observation. Never train from
// packet sizes, IPs, row numbers or generations supplied by the browser.
func (l *behaviorLearner) prepareReviews(batch []behaviorInput, v *behaviorView, now time.Time) {
	if l.reviews == nil {
		l.reviews = map[string]reviewSample{}
	}
	maps.DeleteFunc(l.reviews, func(_ string, r reviewSample) bool { return !r.expires.After(now) })
	v.tokens = map[string]string{}
	v.guesses = map[string]string{}
	for _, b := range batch {
		e := b.example
		if !e.Features.Valid() {
			continue
		}
		label := e.Label
		if label == "" {
			label = v.previous[b.generation]
		}
		if label == "" {
			label = v.predictions[b.generation]
		}
		c := v.context[b.generation]
		for _, hint := range []string{b.handshakeApp, c.dns, c.group.label} {
			if label == "" && slices.Contains(dpiServiceNames, hint) {
				label = hint
			}
		}
		if c.conflict {
			label = ""
		}
		if d, ok := l.manual[e.Generation]; ok && d.Scope == e.Scope {
			label = d.Label
		}
		token := serviceHash(e.Generation, e.Scope, label, fmt.Sprint(b.at.UnixNano()))
		if _, exists := l.reviews[token]; !exists && len(l.reviews) >= maxFlowRows {
			var oldest string
			for k, r := range l.reviews {
				if oldest == "" || r.expires.Before(l.reviews[oldest].expires) {
					oldest = k
				}
			}
			delete(l.reviews, oldest)
		}
		l.reviews[token] = reviewSample{e, b.key.Source, b.key.Protocol, label, b.at.Add(2 * time.Minute)}
		v.tokens[b.generation] = token
		v.guesses[b.generation] = label
	}
}

func (m *flowModule) feedback(token, kind, label string) (string, error) {
	m.tk.Lock()
	defer m.tk.Unlock()
	now := time.Now()
	l := &m.learner
	l.load(now.Unix())
	r, ok := l.reviews[token]
	e := r.example
	if !ok || !behaviorReady() || !r.expires.After(now) || e.At > now.Unix() {
		return "", errors.New("выборка устарела, обновите таблицу потоков")
	}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	zones, _ := configuredIngress()
	owner := dpiSourceOwners(model, zones, wgMod.Clients(), now)[r.client]
	if owner == "" || serviceHash(r.client, owner, lanProfile(model, zones, r.client), r.protocol) != e.Scope {
		return "", errors.New("устройство или профиль изменились")
	}
	switch kind {
	case "confirm":
		if r.guess == "" || r.guess != label {
			return "", errors.New("уточните приложение вручную")
		}
	case "assign":
	case "wrong", "exclude":
		label = ""
	default:
		return "", errors.New("неизвестное действие обучения")
	}
	if (kind == "assign" || kind == "confirm") && !slices.Contains(dpiServiceNames, label) {
		return "", errors.New("выберите приложение из списка")
	}
	next := *l
	next.model = slices.Clone(l.model)
	next.manual = maps.Clone(l.manual)
	if next.manual == nil {
		next.manual = map[string]manualDecision{}
	}
	next.model = slices.DeleteFunc(next.model, func(x flowml.Example) bool { return x.Generation == e.Generation })
	if label != "" {
		e.Label = label
		if !next.model.Learn(e) {
			return "", errors.New("пример не прошёл проверку")
		}
	}
	next.manual[e.Generation] = manualDecision{e.Scope, label, kind, e.At}
	if len(next.manual) > flowml.MaxExamples {
		return "", errors.New("достигнут лимит ручных отметок")
	}
	next.dirty = true
	next.savedAt = 0
	if err := next.save(now.Unix()); err != nil {
		return "", err
	}
	delete(next.recent, e.Generation)
	maps.DeleteFunc(next.reviews, func(_ string, v reviewSample) bool { return v.example.Generation == e.Generation })
	// Operator feedback is never an independent validation of a prediction.
	maps.DeleteFunc(next.validation, func(k mlClass, _ []mlProof) bool { return k.scope == e.Scope })
	*l = next
	learnedServices.clearML()
	m.mu.Lock()
	m.behavior = nil
	m.mu.Unlock()
	if label == "" {
		return "Пример исключён из обучения. Прогнозы для этого соединения отключены.", nil
	}
	return "Модель обновлена. Приложение — " + label, nil
}

func (l *behaviorLearner) checkpoint() error {
	raw, err := json.Marshal(behaviorStore{l.model, l.manual})
	if err != nil {
		return err
	}
	return saveFile(behaviorFile, raw)
}
