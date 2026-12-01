package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

const reserveSearchFile = "zapret-search.json"

type searchAttempt struct {
	Runs, Failures int
	Next           time.Time
	RetryEndurance bool
	RetryUsed      bool
}
type reserveSearchState struct {
	Key                   string
	Started, FirstReserve time.Time
	Attempts, Repeats     int
	Families              map[string]searchAttempt
}

func loadSearch(key string, now time.Time) reserveSearchState {
	var s reserveSearchState
	if !loadJSON(reserveSearchFile, &s) || s.Key != key || s.Families == nil {
		s = reserveSearchState{Key: key, Started: now, Families: map[string]searchAttempt{}}
	}
	return s
}

func (s reserveSearchState) summary() string {
	text := fmt.Sprintf("Завершено попыток: %d, из них повторных: %d.", s.Attempts, s.Repeats)
	if !s.FirstReserve.IsZero() {
		text += fmt.Sprintf(" Первый подтверждённый резерв через %s.", s.FirstReserve.Sub(s.Started).Round(time.Second))
	}
	return text
}

func (s *reserveSearchState) record(family string, passed, measured bool, now time.Time, endurance bool) {
	a := s.Families[family]
	a.RetryEndurance = endurance && !measured && !a.RetryUsed
	if measured {
		a.RetryUsed = false
	} else if a.RetryEndurance {
		a.RetryUsed = true
	}
	if a.Runs > 0 {
		s.Repeats++
	}
	a.Runs++
	s.Attempts++
	switch {
	case a.RetryEndurance:
		a.Next = now.Add(time.Minute)
	case !measured:
		a.Next = now.Add(10 * time.Minute)
	case passed:
		a.Failures = 0
		a.Next = now.Add(23 * time.Hour)
		if s.FirstReserve.IsZero() {
			s.FirstReserve = now
		}
	default:
		a.Failures++
		a.Next = now.Add(time.Duration(min(a.Failures, 4)) * 6 * time.Hour)
	}
	s.Families[family] = a
	if err := saveJSON(reserveSearchFile, *s); err != nil {
		Log("WARN", "zapret2: запись истории поиска: %v", err)
	}
}

// These profiles test independent TLS choices for the video CDN and other sites.
func serviceReserveCatalog() []zStrategy {
	var profiles []zStrategy
	for _, video := range []string{"fakedsplit", "fakeddisorder", "multisplit", "hostfakesplit", "fake", "multidisorder"} {
		for _, other := range []string{"fakedsplit", "fake", "multisplit", "multidisorder", "hostfakesplit", "fakeddisorder"} {
			if video == other {
				continue
			}
			base := strings.TrimSuffix(zapretBaseArgs, " --payload=tls_client_hello")
			args := base + " --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=tls_client_hello " + zapretStepArgs[video] +
				" --new --filter-tcp=443 --payload=tls_client_hello " + zapretStepArgs[other] + " " + quicStepArgs
			profiles = append(profiles, zStrategy{Name: "Видео CDN · " + video + " / остальной TLS · " + other, Args: args})
		}
	}
	return profiles
}

// Use the compiler shared with manual drafts. Each generated TLS profile has
// one split mechanism at most; fake and the separate UDP profile are optional.
func searchCatalog(saved []zStrategy) []zStrategy {
	list := slices.Clone(saved)
	for _, primary := range []string{"", "multisplit", "multidisorder", "hostfakesplit", "fakedsplit", "fakeddisorder"} {
		for _, fake := range []bool{false, true} {
			for _, quic := range []bool{false, true} {
				var steps []string
				if fake {
					steps = append(steps, "fake")
				}
				if primary != "" {
					steps = append(steps, primary)
				}
				if quic {
					steps = append(steps, "quic_initial")
				}
				args, err := compileDraftSteps(steps)
				if err == nil && !slices.ContainsFunc(list, func(x zStrategy) bool { return x.Args == args }) {
					list = append(list, zStrategy{Name: "Поиск · " + strings.Join(steps, " + "), Args: args})
				}
			}
		}
	}
	return append(list, serviceReserveCatalog()...)
}

// Match a service-specific profile to a previous trial while changing one arm.
func controlledTrial(candidate string, trials []strategyObservation) bool {
	return previousFailure(candidate, trials) != ""
}

func previousFailure(candidate string, trials []strategyObservation) string {
	video, other, ok := strings.Cut(strings.TrimPrefix(candidate, "Видео CDN · "), " / остальной TLS · ")
	for i := len(trials) - 1; i >= 0; i-- {
		t := trials[i]
		if t.Test != "reserve_browser_90s" {
			continue
		}
		if t.Steps == candidate {
			return t.Focus
		}
		if !ok || t.Passed == t.Total {
			continue
		}
		v, o, split := strings.Cut(strings.TrimPrefix(t.Steps, "Видео CDN · "), " / остальной TLS · ")
		if !split {
			// A single TLS method followed by QUIC was used for both services.
			v, split = strings.CutSuffix(t.Steps, "+quic_initial")
			if !split || strings.Contains(v, "+") {
				continue
			}
			o = v
		}
		if (t.Focus == "video" && other == o && video != v) ||
			(t.Focus == "discord" && video == v && other != o) {
			return t.Focus
		}
	}
	return ""
}

type searchChoice struct {
	profile                           zStrategy
	renewal, failures, runs, distance int
	controlled                        bool
	retryEndurance                    bool
}

func (m *zapret2) searchQueue(current int, now time.Time, state reserveSearchState, assembled ...zStrategy) []searchChoice {
	active := reserveFamily(m.strat[current].Args)
	protected := map[string]bool{active: true}
	for _, s := range m.strat {
		p := s.Proof
		if p != nil && p.Passed && p.Key == m.poolKey(s.Args) && !p.Checked.After(now) && now.Sub(p.Checked) < 23*time.Hour {
			protected[reserveFamily(s.Args)] = true
		}
	}
	var experience strategyExperience
	loadJSON(experienceFile, &experience)
	history := map[string]int{}
	if experience.Key == m.poolKey("") {
		for _, t := range experience.Trials {
			if t.Test == "reserve_browser_90s" && t.Passed < t.Total {
				names := strings.Split(t.Steps, "+")
				slices.Sort(names)
				history[strings.Join(names, "+")]++
			}
		}
	}
	var choices []searchChoice
	seen := map[string]bool{}
	for _, s := range append(assembled, searchCatalog(m.strat)...) {
		family := reserveFamily(s.Args)
		if protected[family] || seen[family] || !eligiblePoolArgs(s.Args) {
			continue
		}
		a := state.Families[family]
		if now.Before(a.Next) {
			continue
		}
		renewal := 1
		if p := s.Proof; p != nil && p.Key == m.poolKey(s.Args) && !p.Checked.After(now) {
			if !p.Passed && now.Sub(p.Checked) < min(6*time.Hour, s.failureWindow()) {
				continue
			}
			if p.Passed {
				renewal = 0
			}
		}
		seen[family] = true
		distance := 0
		left, right := strings.Split(active, "+"), strings.Split(family, "+")
		for _, x := range left {
			if !slices.Contains(right, x) {
				distance++
			}
		}
		for _, x := range right {
			if !slices.Contains(left, x) {
				distance++
			}
		}
		choices = append(choices, searchChoice{s, renewal, max(a.Failures, history[family]), a.Runs, distance, experience.Key == m.poolKey("") && controlledTrial(family, experience.Trials), a.RetryEndurance})
	}
	sort.SliceStable(choices, func(i, j int) bool {
		a, b := choices[i], choices[j]
		if a.renewal != b.renewal {
			return a.renewal < b.renewal
		}
		if a.retryEndurance != b.retryEndurance {
			return a.retryEndurance
		}
		if a.runs != b.runs {
			return a.runs < b.runs
		}
		if a.controlled != b.controlled {
			return a.controlled
		}
		if a.failures != b.failures {
			return a.failures < b.failures
		}
		return a.distance < b.distance
	})
	return choices
}

// The model may prioritize a listed family for a later trial, but cannot
// supply arguments or change eligibility, proof, cooldown or the live route.
func adviseReserve(model string, names []string, experience []learnedProfile) (string, error) {
	context, _ := json.Marshal(map[string]any{"families": names, "experience": experience})
	payload, _ := json.Marshal(map[string]any{"model": model, "stream": false, "format": "json", "keep_alive": "0s", "options": map[string]int{"num_ctx": 2048, "num_predict": 96, "num_thread": 2}, "messages": []map[string]string{{"role": "system", "content": "Выбери перспективный резерв из списка families по измерениям. Верни JSON с family (точная строка из списка) и кратким reason."}, {"role": "user", "content": string(context)}}})
	id := beginAI(model, "zapret2", "Приоритет очереди")
	updateAI(id, func(e *aiEntry) { e.Request = payload; e.State = "Оценка очереди" })
	client := http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post("http://127.0.0.1:11434/api/chat", "application/json", bytes.NewReader(payload))
	if err != nil {
		message := "Нет соединения с Ollama"
		if os.IsTimeout(err) {
			message = "Истекло время ожидания совета Ollama (5 минут)"
		}
		finishAIEvent(id, message)
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	var envelope struct {
		Done    bool
		Message struct{ Content string }
	}
	var answer struct{ Family, Reason string }
	if err != nil || resp.StatusCode != 200 || len(raw) > 8192 || json.Unmarshal(raw, &envelope) != nil || !envelope.Done || json.Unmarshal([]byte(envelope.Message.Content), &answer) != nil || !slices.Contains(names, answer.Family) {
		finishAIEvent(id, "Допустимый приоритет не получен")
		return "", fmt.Errorf("invalid shortlist response")
	}
	updateAI(id, func(e *aiEntry) { e.Response = string(raw) })
	finishAIEvent(id, "Предложен приоритет: "+answer.Family)
	return answer.Family, nil
}
