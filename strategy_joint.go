package main

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// All trials use the same fallback and UDP section. Each neighbour changes
// exactly one service-specific TLS choice. Only canonical tuples can run.
const jointPrefix = "Совместная · "

type jointMethods [3]string

var jointServices = []string{"video", "player", "discord"}
var jointLabels = []string{"YouTube CDN", "YouTube и плеер", "Discord"}
var jointDomains = []string{"googlevideo.com", "youtube.com,ytimg.com", "discord.com,discord.gg,discordapp.com,discordapp.net,discord.media"}

func (j jointMethods) profile() zStrategy {
	var parts []string
	for i, m := range j {
		if !slices.Contains(tlsOptions, m) {
			return zStrategy{}
		}
		parts = append(parts, "--filter-tcp=443 --hostlist-domains="+jointDomains[i]+" --payload=tls_client_hello "+zapretStepArgs[m])
	}
	parts = append(parts, "--filter-tcp=443 --payload=tls_client_hello "+zapretStepArgs["fakedsplit"])
	return zStrategy{Name: jointPrefix + strings.Join(j[:], " / "), Args: zapretProfileHeader + " " + strings.Join(parts, " --new ") + " " + quicStepArgs}
}

var jointNames = func() map[string]string {
	names := map[string]string{}
	for _, v := range tlsOptions {
		for _, p := range tlsOptions {
			for _, d := range tlsOptions {
				profile := (jointMethods{v, p, d}).profile()
				names[profile.Args] = profile.Name
			}
		}
	}
	return names
}()

func readJoint(name string) (jointMethods, bool) {
	var methods jointMethods
	tail, ok := strings.CutPrefix(name, jointPrefix)
	fields := strings.Split(tail, " / ")
	if !ok || len(fields) != len(methods) {
		return methods, false
	}
	for i, s := range fields {
		if !slices.Contains(tlsOptions, s) {
			return methods, false
		}
		methods[i] = s
	}
	return methods, true
}
func jointAction() Action {
	return Action{ID: "joint", Title: "Найти и проверить стратегию",
		Confirm: "До шести испытаний в отдельной сети. Проверим сайты, CDN и плеер YouTube, Discord Gateway и выбранные сетевые этапы. С браузером добавится 90 секунд просмотра видео и трафик ролика на профиль. Рабочая стратегия сохранится.",
		Args: []Field{{Key: "playback", Title: "Проверять просмотр YouTube в Chromium (нужен испытательный браузер)", Type: "bool", Value: "false"},
			{Key: "advice", Title: "Привлекать настроенную локальную модель Ollama", Type: "bool", Value: "true"},
			{Key: "force", Title: "Начать заново без пропуска недавних попыток", Type: "bool", Value: "false"}}}
}

func screenTargets(plan screenPlan) []string {
	targets := (&zapret2{}).targets()
	if plan&screenJoint != 0 {
		for _, t := range []string{"ytvideo", "ytspeed"} {
			if !slices.Contains(targets, t) {
				targets = append(targets, t)
			}
		}
	}
	return targets
}

func serviceResult(o searchObservation, i int) string {
	group := [][]string{{"yt_cdn", "yt_short", "yt_playback"}, {"yt_home", "yt_player"}, {"dc_gateway", "dc_site", "dc_gateway_http", "dc_cdn_http", "dc_api", "dc_cdn"}}[i]
	found := false
	for _, stage := range group {
		if o.Checks[stage] == "fail" {
			return "fail"
		}
		if o.Checks[stage] == "ok" {
			found = true
		}
	}
	if found {
		return "ok"
	}
	return ""
}

type jointChoice struct {
	profile zStrategy
	reason  string
	rank    int
}

// Use whole-profile outcomes only for final acceptance. The planner retains
// successful components from failed trials, scoped to this test and network.
func (h searchHistory) jointNext(plan screenPlan, attempted map[string]bool, base *searchObservation) []jointChoice {
	var choices []jointChoice
	var seed jointMethods
	if base == nil {
		for i := range seed {
			seed[i] = tlsOptions[0]
		}
		return []jointChoice{{seed.profile(), "Исходный замер всех этапов на одинаковых настройках", 0}}
	}
	seed, ok := readJoint(base.Method)
	if !ok {
		return nil
	}
	for i, service := range jointServices {
		if serviceResult(*base, i) != "fail" {
			continue
		}
		trials := 0
		for name := range attempted {
			past, valid := readJoint(name)
			if valid && past[i] != seed[i] {
				past[i] = seed[i]
				if past == seed {
					trials++
				}
			}
		}
		for _, option := range tlsOptions {
			if option == seed[i] {
				continue
			}
			next := seed
			next[i] = option
			p := next.profile()
			if attempted[p.Name] {
				continue
			}
			success, failed := 0, 0
			for _, o := range h {
				j, valid := readJoint(o.Method)
				if !valid || j[i] != option || (o.Source != "joint" && o.Source != "reserve") || o.Plan != plan || o.Verdict == "shared" || o.Verdict == "unknown" {
					continue
				}
				switch serviceResult(o, i) {
				case "ok":
					success++
				case "fail":
					failed++
				}
			}
			score := 100*(success+1)/(success+failed+2) - 5*trials
			if base.Focus == service {
				score += 100
			}
			reason := fmt.Sprintf("%s · %s → %s. Остальные настройки сохранены. По этому методу успехов %d, сбоев %d.", jointLabels[i], seed[i], option, success, failed)
			choices = append(choices, jointChoice{p, reason, score})
		}
	}
	sort.SliceStable(choices, func(i, j int) bool { return choices[i].rank > choices[j].rank })
	return choices
}

func (l *strategyLab) jointRun(ctx context.Context, z *zapret2, network string, plan screenPlan, force bool, probe func(context.Context, zStrategy, screenPlan) isolatedResult) {
	now := time.Now()
	h := readSearchHistory(network, now)
	tried := map[string]bool{}
	var best *searchObservation
	if !force {
		if failure := h.recentCandidateFailure(now); failure != nil {
			best = failure
			tried[failure.Method] = true
		}
		for i := range h {
			o := &h[i]
			if o.Plan != plan || o.Source != "joint" || now.Sub(o.At) >= 30*time.Minute {
				continue
			}
			if o.Verdict == "pass" {
				z.tk.Lock()
				cached := slices.ContainsFunc(z.strat, func(p zStrategy) bool { return strategySteps(p.Args) == o.Method && p.cachedScreen(network, plan, now) })
				z.tk.Unlock()
				if cached && !h.newFailure(*o) {
					l.finishCandidate(z, network, plan, o.Method, true)
					return
				}
				continue
			}
			if o.Checks["h3_light"] == "fail" || o.Checks["h3_video"] == "fail" || o.Verdict != "observed" || o.Focus == "control" || o.Focus == "" || o.Checks["sites"] == "fail" || plan&screenSTUN != 0 && o.Checks["stun"] != "ok" || o.Checks["control"] == "fail" || strings.Contains(o.Stats, "DNS") {
				continue
			}
			tried[o.Method] = true
			if best == nil || o.At.After(best.At) && betterSearch(*best, *o) {
				best = o
			}
		}
	}
	for n := 1; n <= 6; n++ {
		if ctx.Err() != nil {
			l.setSt(1, false, "Поиск отменён", "Завершённые замеры сохранены")
			return
		}
		choices := h.jointNext(plan, tried, best)
		if len(choices) == 0 {
			l.setSt(1, false, "Нет подходящего изменения", "Проверьте диагностику. Недавние попытки пропускаются 30 минут.")
			return
		}
		choice := choices[0]
		if l.advice && len(choices) > 1 {
			l.setSt(0, false, "Анализ результатов", "Выбор между равноценными вариантами")
			choice = jointAdvice(ctx, choices, h)
		}
		p := choice.profile
		tried[p.Name] = true
		z.tk.Lock()
		if idx := slices.IndexFunc(z.strat, func(s zStrategy) bool { return s.Args == p.Args }); idx >= 0 {
			p = z.strat[idx]
		} else if z.index(p.Name) < 0 {
			l.generated[p.Name] = p.Args
		}
		valid := l.validSearch(ctx, z, p, network, plan)
		z.tk.Unlock()
		if !valid {
			l.setSt(1, false, "Поиск остановлен", "Отмена или изменение условий")
			return
		}
		l.setSt(0, false, fmt.Sprintf("Проверка нового кандидата · %d из 6", n), choice.reason)
		started := time.Now()
		result := probe(ctx, p, plan)
		z.tk.Lock()
		err := l.storeScreen(ctx, z, p, network, plan, result)
		observation := observeSearch(p, "joint", plan, result, screenTargets(plan), choice.reason, time.Now())
		observation.DurationMS = observation.At.Sub(started).Milliseconds()
		reference := ""
		if best != nil {
			reference = best.Method
		}
		if err == nil {
			err = rememberSearch(network, observation, reference)
		}
		z.tk.Unlock()
		if err != nil {
			l.setSt(1, false, "Поиск остановлен", err.Error())
			return
		}
		h = readSearchHistory(network, time.Now())
		if observation.Verdict == "pass" {
			l.finishCandidate(z, network, plan, observation.Method, false)
			return
		}
		if observation.Verdict == "unknown" || observation.Focus == "" || observation.Checks["control"] == "fail" || observation.Checks["stun"] == "fail" || observation.Checks["h3_light"] == "fail" || observation.Checks["h3_video"] == "fail" || observation.Checks["sites"] == "fail" || result.Screen == nil || result.Screen.Plan != plan&screenNetwork || result.Screen.Windows != plan.windows() || result.Screen.Issue != "" {
			l.setSt(1, false, "Нужна диагностика", "Непройденные этапы · "+observation.failures()+" · "+result.Detail+" "+result.BrowserDetail)
			return
		}
		if strings.Contains(observation.Stats, "DNS") {
			l.setSt(1, false, "Проверьте DNS испытательной сети", "Ошибка определения адреса. Повторите поиск после восстановления DNS.")
			return
		}
		if best == nil || best.Source != "joint" || betterSearch(*best, observation) {
			best = &observation
		}
	}
	l.setSt(1, false, "Завершены шесть испытаний", "Все этапы вместе пока не пройдены. Следующий запуск учтёт полученные результаты.")
}

// Only an improvement without a regression can become the next reference.
func betterSearch(base, next searchObservation) bool {
	if base.Plan != next.Plan || base.Source != next.Source {
		return false
	}
	gain := false
	for stage, status := range base.Checks {
		if status == "ok" && next.Checks[stage] != "ok" {
			return false
		}
		if status == "fail" && next.Checks[stage] == "ok" {
			gain = true
		}
	}
	return gain
}

func jointAdvice(ctx context.Context, choices []jointChoice, h searchHistory) jointChoice {
	model := aiModel()
	if model == "" || strings.HasSuffix(strings.ToLower(model), ":cloud") || strings.HasSuffix(strings.ToLower(model), "-cloud") || choices[0].rank != choices[1].rank || !draftRequest.TryLock() {
		return choices[0]
	}
	defer draftRequest.Unlock()
	var names []string
	for _, c := range choices {
		if c.rank != choices[0].rank {
			break
		}
		names = append(names, c.profile.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	family, err := adviseReserve(ctx, model, names, nil, h.forModel())
	if err == nil {
		for _, c := range choices {
			if c.profile.Name == family {
				c.reason = "По совету Ollama · " + c.reason
				return c
			}
		}
	}
	return choices[0]
}
