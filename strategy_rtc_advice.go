package main

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

// A recommendation is bound to the exact failed run and may break only
// a remaining tie. The scheduler rechecks eligibility after the request.
type rtcAdvice struct{ run, name, model string }

func rtcAdvisor() string {
	model := aiModel()
	lower := strings.ToLower(model)
	if !cfgBool("strategies.rtcAdvice", true) || strings.HasSuffix(lower, ":cloud") || strings.HasSuffix(lower, "-cloud") {
		return ""
	}
	return model
}

func (m *zapret2) rtcShortlist(b *strategyLedger, c rtcSettings, now time.Time, slots []int) []rtcOption {
	list := b.rtcOptions(c, now)
	if len(list) == 0 {
		return nil
	}
	protected := map[string]bool{}
	for _, i := range slots {
		protected[diversityKey(m.strat[i].Args)] = true
	}
	if i := m.index(m.running); i >= 0 {
		protected[diversityKey(m.strat[i].Args)] = true
	}
	return slices.DeleteFunc(list, func(o rtcOption) bool {
		return protected[diversityKey(o.profile.Args)] || !eligiblePoolArgs(o.profile.Args)
	})
}

func (a rtcAdvice) pick(list []rtcOption) rtcOption {
	first := list[0]
	if len(list) > 1 && a.run == first.run && a.model != "" && a.model == rtcAdvisor() {
		for _, opt := range list {
			if opt.rank == first.rank && opt.profile.Name == a.name {
				opt.reason += " · при равной оценке выбрала Ollama"
				return opt
			}
		}
	}
	return first
}

func (m *zapret2) requestRTCAdvice(l *strategyLab, b *strategyLedger, c rtcSettings, at time.Time) {
	model := rtcAdvisor()
	if Sim || model == "" || !c.Enabled || !automationEnabled() || !cfgBool("strategies.search", true) || !cfgBool("strategies.refill", true) {
		return
	}
	slots := m.poolSlots(m.index(m.running), at)
	if len(slots) >= reserveTarget() || at.Before(b.Reset) && b.Used >= hourlyCandidateBudget() {
		return
	}
	options := m.rtcShortlist(b, c, at, slots)
	if len(options) < 2 || options[0].rank != options[1].rank || !draftRequest.TryLock() {
		return
	}
	advice := rtcAdvice{run: options[0].run, model: model}
	var names []string
	changes := map[string]string{}
	for _, opt := range options {
		if opt.rank == options[0].rank {
			names = append(names, opt.profile.Name)
			changes[opt.profile.Name] = opt.description
		}
	}
	// The in-memory list contains only canonical method names, bounded
	// counters and typed phase labels. No server, URL or bot data.
	history := b.adviceHistory(c, at)
	ctx, cancel := context.WithTimeout(workers.Context(), 15*time.Second)
	m.controller.cancelAdvice = cancel
	m.controller.awaitingAdvice = advice.run
	if !workers.Go(func() {
		defer draftRequest.Unlock()
		defer cancel()
		name, err := adviseShortlist(ctx, model, names, nil, history, changes)
		m.tk.Lock()
		defer m.tk.Unlock()
		m.controller.cancelAdvice = nil
		if m.controller.awaitingAdvice != advice.run {
			return
		}
		m.controller.awaitingAdvice = ""
		if m.controller.book == b && rtcConfig() == c {
			if err == nil && ctx.Err() == nil && rtcAdvisor() == model {
				advice.name = name
				m.controller.advice = advice
			}
			requestRefresh(l)
		}
	}) {
		cancel()
		m.controller.cancelAdvice = nil
		m.controller.awaitingAdvice = ""
		draftRequest.Unlock()
	}
}

func (b *strategyLedger) adviceHistory(c rtcSettings, at time.Time) []searchObservation {
	var history []searchObservation
	for _, s := range b.rtcHistory(c, at) {
		status := "fail"
		if s.report.Status == testPass {
			status = "ok"
		}
		history = append(history, searchObservation{
			Method: strategySteps(b.Rows[s.report.Strategy].Args), Source: "reserve", At: s.report.At,
			Checks: map[string]string{"dc_rtc": status}, Verdict: "observed",
			RTC: s.report.evidence(s.variant, s.report.WebRuns, s.report.Streak),
		})
		if len(history) >= 5 {
			break
		}
	}
	// Include diagnostic observations separately. They do not vote against
	// a profile or confirm it, even when the same symptom recurs.
	for i, added := len(b.RTC)-1, 0; i >= 0 && added < 3; i-- {
		r := b.RTC[i]
		row := b.Rows[r.Strategy]
		if row == nil || !b.recentSession(r, c, at) || !r.discoveryIssue() {
			continue
		}
		v, _ := parseRTC(row.Args)
		e := r.evidence(v, r.WebRuns, 0)
		e.Repetitions = b.sameSymptom(r, at)
		history = append(history, searchObservation{Method: strategySteps(row.Args), Source: "reserve", At: r.At, Verdict: "unknown", RTC: e})
		added++
	}
	return history
}

var rtcHypotheses = []string{"Проверить формат ответа в тестере", "Проверить посторонние пакеты", "Проверить смену сеанса", "Недостаточно данных"}

func discoveryPayload(model string, history []searchObservation) []byte {
	data, _ := json.Marshal(map[string]any{"hypotheses": rtcHypotheses, "observations": history})
	body, _ := json.Marshal(map[string]any{"model": model, "format": "json", "stream": false, "keep_alive": "0s",
		"options": map[string]int{"num_ctx": 4096, "num_thread": 2, "num_predict": 160},
		"messages": []map[string]string{
			{"role": "system", "content": "Проанализируй повторяющиеся сбои Discord Discovery. Сравни этап, ConnectedMS, счётчики, LastDrop и Repetitions. Укажи, есть ли продвижение и насколько надёжен вывод. Неопределённый ответ не доказывает блокировку. Верни JSON с family (строго одна строка из hypotheses) и reason (краткое объяснение на русском)."},
			{"role": "user", "content": string(data)},
		}})
	return body
}

// A repeated ambiguous response is worth diagnosing even without a tie.
// No queue slot, admission decision or scheduler wait depends on this call.
func (m *zapret2) diagnoseDiscovery(b *strategyLedger, c rtcSettings, at time.Time) {
	model := rtcAdvisor()
	if Sim || model == "" || !automationEnabled() || !cfgBool("strategies.search", true) || len(b.RTC) == 0 {
		return
	}
	r := b.RTC[len(b.RTC)-1]
	if !r.discoveryIssue() || !b.recentSession(r, c, at) || b.sameSymptom(r, at) != 2 || !draftRequest.TryLock() {
		return
	}
	payload := discoveryPayload(model, b.adviceHistory(c, at))
	ctx, cancel := context.WithTimeout(workers.Context(), 15*time.Second)
	m.controller.cancelAdvice = cancel
	if !workers.Go(func() {
		defer draftRequest.Unlock()
		defer cancel()
		id := beginAI(model, "zapret2", "Диагностика Discord RTC")
		updateAI(id, func(e *aiEntry) { e.Request = payload; e.State = "Анализ повторных сбоев" })
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		name, err := requestAIChoice(ctx, client, id, rtcHypotheses, payload, "Гипотеза RTC · ")
		m.tk.Lock()
		defer m.tk.Unlock()
		m.controller.cancelAdvice = nil
		if err != nil || ctx.Err() != nil || m.controller.book != b || b.Epoch != r.Epoch || rtcConfig() != c || rtcAdvisor() != model {
			return
		}
		for i := len(b.RTC) - 1; i >= 0; i-- {
			if b.RTC[i].ID == r.ID {
				b.RTC[i].Hypothesis = name
				if err := b.save(); err != nil {
					Log("ERROR", "Сохранение гипотезы RTC · %v", err)
				}
				break
			}
		}
	}) {
		cancel()
		m.controller.cancelAdvice = nil
		draftRequest.Unlock()
	}
}
