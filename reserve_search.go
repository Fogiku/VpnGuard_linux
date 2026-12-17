package main

import (
	"context"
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

const discordFamily = "Discord · "
const videoFamily = "Видео CDN · "
const otherTLS = " / остальной TLS · "

// The same catalogue drives admission, learning, and the isolated search.
// Keep the original video names and arguments stable across upgrades.
var serviceProfiles = buildServiceProfiles()
var serviceNames = func() map[string]string {
	names := make(map[string]string, len(serviceProfiles))
	for _, p := range serviceProfiles {
		names[p.Args] = p.Name
	}
	return names
}()

func buildServiceProfiles() []zStrategy {
	var profiles []zStrategy
	for _, method := range []string{"fakedsplit", "fakeddisorder", "multisplit", "hostfakesplit", "fake", "multidisorder"} {
		for _, other := range []string{"fakedsplit", "fake", "multisplit", "multidisorder", "hostfakesplit", "fakeddisorder"} {
			if method == other {
				continue
			}
			for _, service := range []struct{ label, domains string }{
				{videoFamily, "googlevideo.com"},
				{discordFamily, "discord.com,discord.gg,discordapp.com,discordapp.net,discord.media"},
			} {
				args := zapretProfileHeader + " --filter-tcp=443 --hostlist-domains=" + service.domains + " --payload=tls_client_hello " + zapretStepArgs[method] +
					" --new --filter-tcp=443 --payload=tls_client_hello " + zapretStepArgs[other] + " " + quicStepArgs
				profiles = append(profiles, zStrategy{Name: service.label + method + otherTLS + other, Args: args})
			}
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
	return append(list, serviceProfiles...)
}

// Match a service-specific profile to a previous trial while changing one arm.
func controlledTrial(candidate string, trials []strategyObservation) bool {
	return previousFailure(candidate, trials) != ""
}

// A controlled alternative must preserve the other service and QUIC.
// Single-method TLS with QUIC is the common starting point for both catalogues.
func serviceMethods(name string) (video, discord, other string, ok bool) {
	for _, prefix := range []string{videoFamily, discordFamily} {
		if tail, found := strings.CutPrefix(name, prefix); found {
			method, rest, split := strings.Cut(tail, otherTLS)
			if prefix == discordFamily {
				return rest, method, rest, split
			}
			return method, rest, rest, split
		}
	}
	base, quic := strings.CutSuffix(name, "+quic_initial")
	return base, base, base, quic && slices.Contains(tlsOptions, base)
}

func previousFailure(candidate string, trials []strategyObservation) string {
	video, discord, other, ok := serviceMethods(candidate)
	for i := len(trials) - 1; i >= 0; i-- {
		t := trials[i]
		if t.Test != "reserve_browser_90s" {
			continue
		}
		if t.Steps == candidate {
			if t.Passed >= t.Total {
				return ""
			}
			return t.Focus
		}
		if !ok || t.Passed >= t.Total {
			continue
		}
		v, d, rest, split := serviceMethods(t.Steps)
		if !split {
			continue
		}
		if t.Focus == "video" && discord == d && video != v && other == rest ||
			t.Focus == "discord" && video == v && discord != d && (other == rest || strings.HasPrefix(candidate, videoFamily)) {
			return t.Focus
		}
	}
	return ""
}

type searchChoice struct {
	priority                          int
	reason                            string
	profile                           zStrategy
	renewal, failures, runs, distance int
	controlled                        bool
	retryEndurance                    bool
	discordRank                       int
}

func (m *zapret2) searchQueue(current int, now time.Time, state reserveSearchState, assembled ...zStrategy) []searchChoice {
	active := ""
	if current >= 0 {
		active = reserveFamily(m.strat[current].Args)
	}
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
	if experience.Key == m.mediaNetwork() {
		for _, t := range experience.Trials {
			if t.Test == "reserve_browser_90s" && t.Passed < t.Total {
				names := strings.Split(t.Steps, "+")
				slices.Sort(names)
				history[strings.Join(names, "+")]++
			}
		}
	}
	network := m.mediaNetwork()
	key := network
	observations := readSearchHistory(network, now)
	next := observations.alternatives()
	alternatives := map[string]bool{}
	for _, profile := range next {
		alternatives[profile.Args] = true
	}
	var choices []searchChoice
	seen := map[string]bool{}
	for _, s := range append(append(assembled, searchCatalog(m.strat)...), next...) {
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
		focus := ""
		if experience.Key == key {
			focus = previousFailure(family, experience.Trials)
		}
		rank := 0
		if report := s.screenResult(network, now); report != nil {
			rank = report.discordRank()
		}
		if focus == "discord" && strings.HasPrefix(family, discordFamily) && rank == 0 {
			rank = 1
		}
		priority, reason := observations.priority(s, focus, now)
		if priority == 0 && alternatives[s.Args] {
			priority = 3
			reason = "Проверить изменение одного проблемного компонента совместного профиля"
		}
		if renewal == 0 {
			reason = "Обновление истекающей проверки резерва"
		} else if a.RetryEndurance {
			reason = "Однократный повтор неполного замера 90 с"
		}
		choices = append(choices, searchChoice{priority: priority, reason: reason, profile: s, renewal: renewal, failures: max(a.Failures, history[family]), runs: a.Runs, distance: distance, controlled: focus != "", retryEndurance: a.RetryEndurance, discordRank: rank})
	}
	sort.SliceStable(choices, func(i, j int) bool {
		a, b := choices[i], choices[j]
		if a.renewal != b.renewal {
			return a.renewal < b.renewal
		}
		if a.retryEndurance != b.retryEndurance {
			return a.retryEndurance
		}
		if a.priority != b.priority {
			return a.priority > b.priority
		}
		if a.runs != b.runs {
			return a.runs < b.runs
		}
		if a.discordRank != b.discordRank {
			return a.discordRank > b.discordRank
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
func adviseReserve(ctx context.Context, model string, names []string, experience []learnedProfile, observations []searchObservation) (string, error) {
	return adviseShortlist(ctx, model, names, experience, observations, nil)
}
func adviseShortlist(ctx context.Context, model string, names []string, experience []learnedProfile, observations []searchObservation, changes map[string]string) (string, error) {
	payload := shortlistPayload(model, names, experience, observations, changes)
	id := beginAI(model, "zapret2", "Приоритет очереди")
	updateAI(id, func(e *aiEntry) { e.Request = payload; e.State = "Оценка очереди" })
	client := http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return requestShortlist(ctx, &client, id, names, payload)
}

func requestShortlist(ctx context.Context, client *http.Client, id uint64, names []string, payload []byte) (string, error) {
	return requestAIChoice(ctx, client, id, names, payload, "Предложен приоритет: ")
}
func requestAIChoice(ctx context.Context, client *http.Client, id uint64, names []string, payload []byte, label string) (string, error) {
	resp, err := postAIContext(ctx, client, "http://127.0.0.1:11434/api/chat", payload)
	if err != nil {
		message := "Нет соединения с Ollama"
		if os.IsTimeout(err) {
			message = "Истекло время ожидания совета Ollama"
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
	finishAIEvent(id, label+answer.Family)
	return answer.Family, nil
}

func shortlistPayload(model string, names []string, experience []learnedProfile, observations []searchObservation, changes map[string]string) []byte {
	request := map[string]any{"families": names, "experience": experience, "recent_trials": observations}
	if len(changes) > 0 {
		request["rtc_changes"] = changes
	}
	context, _ := json.Marshal(request)
	payload, _ := json.Marshal(map[string]any{"model": model, "stream": false, "format": "json", "keep_alive": "0s", "options": map[string]int{"num_ctx": 4096, "num_predict": 96, "num_thread": 2}, "messages": []map[string]string{{"role": "system", "content": "Выбери вариант только из families. Сопоставь recent_trials по этапам YouTube (yt_) и Discord (dc_). Порядок методов в совместном профиле — видео, плеер, Discord. Если передан rtc_changes, выбери только один из этих вариантов. Учитывай код и этап RTC, счётчики очереди и вызовов Lua. WebRuns=0 означает пропуск веб-проверок. Оцени повторяемость Repetitions, достоверность Confidence и этап сбоя. При одинаковых неопределённых результатах отметь возможную ошибку тестера и отсутствие прогресса в reason. Береги рабочие этапы. Пропущенные этапы неизвестны. Статусы unknown и shared не доказывают отказ профиля. STUN и H3 не подтверждают голос или стрим. Укажи измерение, цель и ожидаемое изменение. Верни JSON с family (точная строка из списка) и кратким reason."}, {"role": "user", "content": string(context)}}})
	return payload
}
