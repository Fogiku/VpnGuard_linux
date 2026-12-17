package main

import (
	"slices"
	"strings"
	"time"
)

func dueStrategyCheck(rows []*strategyRecord, rtc rtcSettings, now time.Time) strategyTask {
	if !cfgBool("strategies.recheck", true) {
		return strategyTask{}
	}
	if rtc.Enabled {
		for _, r := range rows {
			if !now.Before(r.Next) && ((r.Source == "Сохранённая" && r.Status == candidateState) || (r.Status == activeState && r.RTCScope != rtc.scope())) {
				return strategyTask{"Перепроверка", "Проверка существующего профиля", r}
			}
		}
	}
	for _, r := range rows {
		switch r.Status {
		case archivedState, rejectedState, candidateState, testingState:
			continue
		}
		if now.Before(r.Next) && (r.Success.IsZero() || now.Sub(r.Success) < verificationPeriod() || r.Status == retryState || r.Status == problemState || r.Result == testUnclear || r.Result == testError) {
			continue
		}
		return strategyTask{"Перепроверка", r.Status, r}
	}
	return strategyTask{}
}

// The normal queue contains only neighbours of the latest diagnosis and
// the short catalogue. Account for unseen entries in the full catalogue
// before declaring exhaustion. Score only the stages actually measured.
func (b *strategyLedger) untriedJoint(c rtcSettings, protected map[string]bool, history searchHistory) []searchChoice {
	var scores [3]map[string]int
	for i := range scores {
		scores[i] = map[string]int{}
	}
	for _, o := range history {
		j, ok := readJoint(o.Method)
		if !ok || (o.Source != "joint" && o.Source != "reserve") || o.Verdict == "unknown" || o.Verdict == "shared" {
			continue
		}
		for i, method := range j {
			switch serviceResult(o, i) {
			case "ok":
				scores[i][method]++
			case "fail":
				scores[i][method]--
			}
		}
	}
	var choices []searchChoice
	for args, name := range jointNames {
		p := zStrategy{Args: args, Name: name}
		if !b.available(p, c) || protected[diversityKey(args)] {
			continue
		}
		methods, _ := readJoint(name)
		score := 0
		for i, method := range methods {
			score += scores[i][method]
		}
		choices = append(choices, searchChoice{profile: p, priority: score,
			reason: "Ближайшие варианты исчерпаны · следующий совместный профиль по результатам этапов"})
	}
	slices.SortFunc(choices, func(a, b searchChoice) int {
		if a.priority != b.priority {
			return b.priority - a.priority
		}
		return strings.Compare(a.profile.Name, b.profile.Name)
	})
	return choices
}

func (b *strategyLedger) startCandidate(task strategyTask, now time.Time) {
	b.LastRecheck = task.kind == "Перепроверка"
	if task.kind == "Проверка" {
		b.Used++
	}
	b.begin(task.record, now)
}
