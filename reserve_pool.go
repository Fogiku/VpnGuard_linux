package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed deploy/reserve_pool_setup.sh
var reserveSetupScript string

//go:embed deploy/reserve_pool_probe.py
var reservePoolWorker string

//go:embed deploy/reserve_pool_net.py
var reserveNetworkWorker string

//go:embed deploy/probe_client_playback.py
var reservePlaybackProbe string

//go:embed deploy/probe_native_watchtime.py
var reserveNativePlayback string

var validReserveVideo = regexp.MustCompile(`^[A-Za-z0-9_-]{11}$`)

const reservePoolTarget = 3

type reserveProof struct {
	Key     string
	Checked time.Time
	Passed  bool
}

func (m *zapret2) poolKey(args string) string {
	data, _ := json.Marshal([]any{args, m.targets(), cfg("zapret.reserveVideo", "jNQXAC9IVRw"), cfg("net.wan", ""), cfg("zapret.reserveDNS", "")})
	if args != "" {
		data = append(data, m.mediaNetwork()...)
		if plan := scheduledNetwork(); plan != 0 {
			data = append(data, byte(plan))
		}
		if _, assembled := readRecipe(args); assembled {
			return draftHash("assembled:" + m.armFile() + string(data))
		}
		return draftHash("reserve-90s-v1:" + string(data))
	}
	return draftHash(string(data))
}

func (m *zapret2) poolSlots(current int, now time.Time) []int {
	slots := m.provenIndices(current, now)
	return slots[:min(len(slots), reservePoolTarget)]
}

// Different orders of the same mechanisms share a reserve slot.
func reserveFamily(args string) string {
	steps := strategySteps(args)
	if steps == "" {
		return strings.Join(strings.Fields(args), " ")
	}
	names := strings.Split(steps, "+")
	slices.Sort(names)
	return strings.Join(names, "+")
}

func (m *zapret2) provenIndices(current int, now time.Time) []int {
	var slots []int
	seen := map[string]bool{}
	if current >= 0 {
		seen[reserveFamily(m.strat[current].Args)] = true
	}
	network := m.mediaNetwork()
	for i, s := range m.strat {
		if !s.mediaAllowed(network, now) {
			continue
		}
		if s.Proof == nil || !s.Proof.Passed || seen[reserveFamily(s.Args)] || s.Proof.Key != m.poolKey(s.Args) || s.Proof.Checked.After(now) || now.Sub(s.Proof.Checked) >= 24*time.Hour {
			continue
		}
		slots = append(slots, i)
		seen[reserveFamily(s.Args)] = true
	}
	return slots
}

// Independent transport profiles may enter the pool only after the normal measured trial.
var transportReserve = zStrategy{
	Name: "TLS fakedsplit + QUIC Initial",
	Args: "--qnum=200 --lua-init=@lua/zapret-lib.lua --lua-init=@lua/zapret-antidpi.lua " +
		"--filter-tcp=443 --payload=tls_client_hello --lua-desync=fakedsplit:pos=midsld:tcp_md5 " +
		"--new --filter-udp=443 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=2",
}

func eligiblePoolArgs(args string) bool {
	if args == transportReserve.Args {
		return true
	}
	for _, base := range builtinZapretStrategies() {
		if args == base.Args {
			return true
		}
	}
	return strategySteps(args) != ""

}

func (m *zapret2) maintainPool(current int) {
	if Sim || !strategyEnabled() || !optimizerAllowsAutomatic() || !cfgBool("zapret.reservePool", false) || current < 0 || m.screenWaiting || cfg("zapret.compareRequest", "") != "" || m.poolBusy || m.poolSetupBusy || m.stopping.Load() || m.compareBusy || !cfgBool("zapret.enabled", true) {
		return
	}
	now := time.Now()
	network := m.mediaNetwork()
	d, draftErr := readLatestDraft()
	fresh := draftErr == nil && d.Original == m.strat[current].Args && d.SHA256+d.Created != m.poolDraftAttempt && !slices.ContainsFunc(m.strat, func(s zStrategy) bool { return s.Args == d.Args })
	armFile := m.armFile()
	arms := readArmPool(armFile)
	if !fresh && !now.Before(m.armAfter) {
		if c, ok := arms.next(now); ok {
			m.startArm(armFile, arms, c, m.running)
			return
		}
	}
	if plan := scheduledNetwork(); plan&loadBits != 0 && readSearchHistory(network, now).loadPause(plan, now) {
		m.poolStatus = loadPauseNote
		return
	}
	if !fresh && now.Before(m.poolNext) {
		return
	}
	if !m.poolAdaptive && !fresh && !slices.ContainsFunc(m.strat, func(s zStrategy) bool {
		return s.FailureSince != 0 && s.Args != m.strat[current].Args && eligiblePoolArgs(s.Args)
	}) && len(m.poolSlots(current, now)) == reservePoolTarget && len(m.poolSlots(current, now.Add(time.Hour))) == reservePoolTarget {
		m.poolStatus = "Три резерва подтверждены"
		return
	}
	m.poolAdaptive = false
	m.poolNext = now.Add(10 * time.Minute)
	activeArgs := m.strat[current].Args
	activeName := m.strat[current].Name
	var candidate zStrategy
	reason := "Проверка гипотезы локальной модели"
	searchKey := m.poolKey(activeArgs)
	state := loadSearch(searchKey, now)
	m.poolSearchMetrics = state.summary()
	queue := m.searchQueue(current, now, state, arms.assemblies(now)...)
	if draftErr == nil && d.Original == activeArgs && eligiblePoolArgs(d.Args) && reserveFamily(d.Args) != reserveFamily(activeArgs) && (fresh || (d.SHA256+d.Created == m.poolDraftRetry && !m.poolRetryAt.IsZero() && !now.Before(m.poolRetryAt))) {
		family := reserveFamily(d.Args)
		duplicate := slices.ContainsFunc(m.poolSlots(current, now), func(i int) bool { return reserveFamily(m.strat[i].Args) == family })
		if !duplicate && !now.Before(state.Families[family].Next) {
			candidate = zStrategy{Name: "ИИ " + d.SHA256[:12], Args: d.Args}
			m.poolRetryAt = time.Time{}
		} else if fresh {
			m.poolDraftAttempt = d.SHA256 + d.Created
		}
	}
	if candidate.Args == "" && len(queue) > 0 {
		best := queue[0]
		for _, q := range queue {
			if q.priority == best.priority && q.retryEndurance == best.retryEndurance && q.discordRank == best.discordRank && q.controlled == best.controlled && q.renewal == best.renewal && q.failures == best.failures && q.runs == best.runs && q.distance <= best.distance+1 && reserveFamily(q.profile.Args) == m.poolAdvice {
				best = q
				break
			}
		}
		candidate = best.profile
		reason = best.reason
	}
	model := aiModel()
	if candidate.Args == "" {
		m.replenishPool(current, now, model, activeName, activeArgs, searchKey, state)
		return
	}
	m.requestPoolAdvice(now, model, queue, candidate, activeArgs, searchKey)
	draftID := ""
	if draftErr == nil && d.Args == candidate.Args {
		draftID = d.SHA256 + d.Created
		m.poolDraftAttempt = draftID
		m.poolDraftActive = draftID
		m.poolDraftResult = ""
	}
	stored := slices.ContainsFunc(m.strat, func(s zStrategy) bool { return s.Args == candidate.Args })

	key := m.poolKey(candidate.Args)
	video := cfg("zapret.reserveVideo", "jNQXAC9IVRw")
	targets := m.targets()
	plan := scheduledNetwork()
	m.poolBusy = true
	m.poolStatus = "Проверяется " + candidate.Name + " · " + reason
	m.setProgress("reserve", "Испытание резерва · "+candidate.Name, 0, 0)
	workers.Go(func() {
		defer m.setProgress("reserve", "", 0, 0)
		var event uint64
		if candidate.failureWindow() == time.Hour {
			event = beginAI("", candidate.Name, "Испытание резерва")
		}
		trial := candidateProbe(workers.Context(), candidate.Args, targets, video, activeArgs, plan)

		job := reserveTrialJob{reason: reason, plan: plan, network: network, candidate: candidate, activeName: activeName, armFile: armFile, key: key, draftID: draftID, stored: stored, state: state}
		m.completeReserveTrial(job, trial, event)
	})
}

func (m *zapret2) replenishPool(current int, now time.Time, model, activeName, activeArgs, searchKey string, state reserveSearchState) {
	m.poolStatus = "Готовых кандидатов нет: ранее испытанные семейства ожидают перепроверки"
	for _, attempt := range state.Families {
		if attempt.Next.After(now) && attempt.Next.Before(m.poolNext) {
			m.poolNext = attempt.Next
		}
	}
	if len(m.poolSlots(current, now)) < reservePoolTarget && model != "" &&
		!strings.HasSuffix(strings.ToLower(model), ":cloud") && !strings.HasSuffix(strings.ToLower(model), "-cloud") &&
		!now.Before(m.poolGenerateAfter) {
		m.poolGenerateAfter = now.Add(15 * time.Minute)
		scenario := "youtube"
		var history strategyExperience
		if loadJSON(experienceFile, &history) && history.Key == m.mediaNetwork() {
			for i := len(history.Trials) - 1; i >= 0; i-- {
				t := history.Trials[i]
				if t.Test != "reserve_browser_90s" || t.Passed >= t.Total || t.Focus == "" {
					continue
				}
				if t.Focus == "discord" {
					scenario = "discord"
				}
				break
			}
		}
		m.poolStatus = "Каталог исчерпан · запрос к локальному ИИ для " + scenario
		workers.Go(func() {
			draft, err := generateZapretDraft(activeName, scenario, "reserve_capacity", model, "http://127.0.0.1:11434/api/chat")
			m.tk.Lock()
			defer m.tk.Unlock()
			if m.stopping.Load() || m.running != activeName || m.poolKey(activeArgs) != searchKey || m.poolBusy {
				return
			}
			if err != nil {
				m.poolStatus = "Пополнение очереди: " + err.Error()
			} else if draft.Status == "draft" {
				m.maintainPool(m.index(m.running))
			} else {
				m.poolStatus = draft.Reason
			}
		})
	}
}

func (m *zapret2) requestPoolAdvice(now time.Time, model string, queue []searchChoice, candidate zStrategy, activeArgs, searchKey string) {
	if model != "" && !strings.HasSuffix(strings.ToLower(model), ":cloud") && !strings.HasSuffix(strings.ToLower(model), "-cloud") && len(queue) > 2 && !now.Before(m.poolGenerateAfter) {
		m.poolGenerateAfter = now.Add(15 * time.Minute)
		var names []string
		for _, q := range queue {
			if q.profile.Args != candidate.Args {
				names = append(names, reserveFamily(q.profile.Args))
			}
			if len(names) == 8 {
				break
			}
		}
		network := m.mediaNetwork()
		history := learnedProfiles(network)
		workers.Go(func() {
			if !draftRequest.TryLock() {
				return
			}
			defer draftRequest.Unlock()
			family, err := adviseReserve(workers.Context(), model, names, history, searchFeedback(network))
			m.tk.Lock()
			defer m.tk.Unlock()
			if err == nil && !m.stopping.Load() && m.poolKey(activeArgs) == searchKey && network == m.mediaNetwork() {
				m.poolAdvice = family
			}
		})
	}
}

type reserveTrialJob struct {
	reason                            string
	plan                              screenPlan
	network                           string
	candidate                         zStrategy
	activeName, armFile, key, draftID string
	stored                            bool
	state                             reserveSearchState
}

func (m *zapret2) completeReserveTrial(job reserveTrialJob, trial isolatedResult, event uint64) {
	candidate, activeName, armFile, key, draftID, stored, state := job.candidate, job.activeName, job.armFile, job.key, job.draftID, job.stored, job.state
	passed, measured, status := trial.Passed, trial.Measured, trial.Detail
	m.tk.Lock()
	defer m.tk.Unlock()
	m.poolBusy = false
	if job.plan != 0 && passed && measured {
		if job.network != m.mediaNetwork() || job.plan != scheduledNetwork() || trial.Screen == nil || trial.Screen.Plan != job.plan || trial.Screen.Windows != job.plan.windows() {
			passed, measured = false, false
			status = "Сетевое измерение не подтверждено · " + status
		} else if !trial.Screen.good() {
			// A shared control service failure cannot be attributed to this profile.
			passed, measured = false, false
			status = "Сетевой этап не пройден · " + trial.Screen.description()
		}
	}
	m.poolStatus = status
	m.poolLastTrial = time.Now().UTC().Format("15:04:05 UTC") + " · " + candidate.Name + " · " + status
	if draftID != "" {
		m.poolDraftActive = ""
		m.poolDraftResult = status
		if measured {
			m.poolNext = time.Now().Add(time.Minute)
		}
	}
	if event != 0 {
		finishAIEvent(event, status)
	}
	if m.stopping.Load() || workers.Context().Err() != nil || !cfgBool("zapret.reservePool", false) || job.network != m.mediaNetwork() || key != m.poolKey(candidate.Args) || m.running != activeName {
		return
	}
	if job.plan != 0 && job.network == m.mediaNetwork() && job.plan == scheduledNetwork() && trial.Passed && trial.Measured && !measured {
		if i := m.index(candidate.Name); i >= 0 && m.strat[i].Args == candidate.Args {
			next := slices.Clone(m.strat)
			next[i].Screen = newScreenReport(next[i], job.network, job.plan, trial, nil)
			next[i].Proof = nil
			if err := saveJSON("zapret2.json", next); err == nil {
				m.strat = next
			} else {
				m.poolStatus = "Ошибка сохранения проверки"
			}
		}
	}
	evidence := trial
	evidence.Measured, evidence.Passed = measured, passed
	observation := observeSearch(candidate, "reserve", job.plan|screenSites, evidence, m.targets(), job.reason, time.Now())
	if err := rememberSearch(job.network, observation, ""); err != nil {
		Log("WARN", "Поиск: %v", err)
	}
	if observation.ZeroLoad && readSearchHistory(job.network, time.Now()).needsLoadControl(observation.Plan, time.Now()) {
		m.poolBusy = true
		m.poolStatus = "Контроль HTTP/3 без обработки"
		if !workers.Go(func() {
			pause := m.controlLoad(workers.Context(), job.network, observation.Plan, directLoad)
			m.tk.Lock()
			defer m.tk.Unlock()
			m.poolBusy = false
			if pause {
				m.poolStatus = loadPauseNote
			} else {
				m.poolStatus = "Контроль HTTP/3 завершён"
			}
		}) {
			m.poolBusy = false
		}
	}
	state.record(reserveFamily(candidate.Args), passed, measured, time.Now(), trial.RetryEndurance)
	m.poolSearchMetrics = state.summary()
	m.poolNext = time.Now().Add(time.Minute)
	if !measured {
		if draftID != "" && m.poolDraftRetry != draftID {
			m.poolDraftRetry = draftID
			m.poolRetryAt = time.Now().Add(time.Minute)
			m.poolNext = time.Now().Add(time.Minute)
		}
		return
	}
	full := 0
	if passed {
		full = 1
	}
	m.learnResult(candidate.Args, "reserve_browser_90s", full, 1, status, trial.Focus)
	if !passed && trial.Focus != "" {
		if recipe, ok := readRecipe(candidate.Args); ok {
			p := readArmPool(armFile)
			for i, v := range recipe {
				if (trial.Focus == "player" && i == 2) || (trial.Focus == "discord" && i == 1) || (trial.Focus == "video" && (i == 0 || i == 3)) {
					k := armKey(i, v)
					a := p[k]
					if a.valid(time.Now()) && time.Since(a.Last) > 30*time.Minute {
						a.Next = time.Now()
						p[k] = a
					}
				}
			}
			if err := saveJSON(armFile, p); err != nil {
				Log("WARN", "zapret2: %v", err)
			}
		}
	}
	// Continue on the next scheduler tick once this isolated worker has exited.
	m.poolNext = time.Time{}
	if candidate.failureWindow() == time.Hour {
		m.updateDraftFailure(candidate, key, passed)
	}
	next := slices.Clone(m.strat)
	i := slices.IndexFunc(next, func(s zStrategy) bool { return s.Args == candidate.Args })
	if i < 0 {
		if stored || !passed {
			return
		} // Deleted while the test was running.
		if slices.ContainsFunc(next, func(s zStrategy) bool { return s.Name == candidate.Name }) {
			return
		}
		next = append(next, candidate)
		i = len(next) - 1
	}
	if job.plan != 0 && trial.Screen != nil {
		next[i].Screen = newScreenReport(next[i], job.network, job.plan, trial, nil)
	}
	next[i].Proof = &reserveProof{Key: key, Checked: time.Now().UTC(), Passed: passed}
	next[i].Last = status
	if passed && !next[i].mediaAllowed(m.mediaNetwork(), time.Now()) {
		m.poolStatus = candidate.Name + " · испытание в изолированной сети пройдено. Для резерва нужны проверки голоса и стрима Discord."
	}
	if next[i].failureExpired(key, passed, time.Now()) && m.canPrune(next[i]) {
		next = slices.Delete(next, i, i+1)
		m.poolStatus = "Удалена стратегия после повторной неудачной проверки: " + candidate.Name
	}
	if err := saveJSON("zapret2.json", next); err != nil {
		m.poolStatus = "Ошибка сохранения результата"
		return
	}
	m.strat = next
}

type isolatedResult struct {
	SiteOutcomes                    []bool            `json:",omitempty"`
	Stages                          map[string]string `json:",omitempty"`
	BrowserDetail                   string            `json:",omitempty"`
	Common, Paired                  bool              `json:",omitempty"`
	Screen                          *strategySample   `json:",omitempty"`
	QUICUnavailable                 bool              `json:",omitempty"`
	RetryEndurance                  bool              `json:",omitempty"`
	Passed, Measured                bool
	Detail                          string
	Focus                           string `json:",omitempty"`
	Rows                            [][]string
	Outcomes                        []bool
	Reasons                         []string `json:",omitempty"`
	CDN, Player                     string   `json:",omitempty"`
	Direct, Candidate               []string `json:",omitempty"`
	DirectSamples, CandidateSamples []applicationProbeSample
	ElapsedMS                       int64
}

// Reserve qualification has a live baseline and includes browser playback.
// Standalone checks and comparisons use the same site worker without playback.
func candidateProbe(ctx context.Context, args string, targets []string, video, baseline string, plan screenPlan) isolatedResult {
	return isolatedWithPlan(ctx, args, targets, video, baseline == "", baseline, "", "", false, plan)
}

func isolatedJob(args string, targets []string, video string, compare bool, base, component string, reverse bool, activeArgs string) isolatedResult {
	return isolatedJobContext(workers.Context(), args, targets, video, compare, base, component, reverse, activeArgs)
}

func isolatedJobContext(ctx context.Context, args string, targets []string, video string, compare bool, base, component string, reverse bool, activeArgs string) isolatedResult {
	return isolatedWithPlan(ctx, args, targets, video, compare, base, component, activeArgs, reverse, 0)
}

func isolatedWithPlan(ctx context.Context, args string, targets []string, video string, compare bool, base, component, activeArgs string, reverse bool, plan screenPlan) isolatedResult {
	parent, err := os.Readlink("/proc/self/ns/net")
	exe, exeErr := os.Executable()
	if err != nil || exeErr != nil {
		return isolatedResult{Detail: "Не удалось определить окружение агента"}
	}
	job := map[string]any{"args": strings.Fields(args), "targets": targets, "video": video, "browserProbe": reservePlaybackProbe, "nativeProbe": reserveNativePlayback, "exe": exe, "parent": parent, "compare": compare}
	plan.bind(job)
	if !compare {
		if dir, err := os.MkdirTemp("/run", "vpnguard-probe-"); err == nil {
			defer os.RemoveAll(dir)
			path := filepath.Join(dir, "progress")
			m := mod("zapret").(*zapret2)
			m.mu.Lock()
			m.reserveProgressPath = path
			m.mu.Unlock()
			defer func() { m.mu.Lock(); m.reserveProgressPath = ""; m.mu.Unlock() }()
			job["progress"] = path
		}
	}
	if base != "" && eligiblePoolArgs(base) {
		job["baseline"] = strings.Fields(base)
		var history strategyExperience
		if loadJSON(experienceFile, &history) && history.Key == (&zapret2{}).mediaNetwork() {
			job["focus"] = previousFailure(strategySteps(args), history.Trials)
		}
	}
	if component != "" {
		job["component"] = component
		job["reverse"] = reverse
		if component == "tcp" && eligiblePoolArgs(activeArgs) {
			job["activeArgs"] = strings.Fields(activeArgs)
		}
	}
	return runIsolatedReserveJobContext(ctx, job, 14*time.Minute)
}

func runIsolatedReserveJobContext(ctx context.Context, job map[string]any, timeout time.Duration) isolatedResult {
	// A dedicated lab has shared nft tables. Let its worker finish cleanup.
	command := "ip"
	cmdArgs := []string{"netns", "exec", "vpnguard-reserve", "unshare", "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--", "python3", "-I", "-c", reservePoolWorker}
	if _, err := os.Stat("/run/netns/vpnguard-reserve"); os.IsNotExist(err) || job["application"] != nil || job["applications"] != nil {
		job["worker"] = reservePoolWorker
		job["wan"] = wanIface()
		job["dns"] = cfg("zapret.reserveDNS", "")
		command = "unshare"
		cmdArgs = []string{"--mount", "--propagation", "private", "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--", "python3", "-I", "-c", reserveNetworkWorker}
	} else if ctx.Err() != nil {
		return isolatedResult{Detail: "Испытание отменено"}
	} else {
		ctx = context.WithoutCancel(ctx)
	}
	input, _ := json.Marshal(job)
	var out string
	var code int
	if _, ok := S.(realSys); ok {
		out, _, code = runSystemCommandContext(ctx, timeout, string(input), command, cmdArgs, true)
	} else {
		out, code = S.Run(timeout, string(input), command, cmdArgs...)
	}
	var result isolatedResult
	if code != 0 || json.Unmarshal([]byte(out), &result) != nil {
		return isolatedResult{Detail: "Испытательная сеть, Python или изоляция процессов недоступны"}
	}
	return result
}

// Invoked only by the pool worker inside its network namespace.
func reserveTargetChecks(targets []string, address, video, host, player string, report func(int, string)) isolatedResult {
	r := isolatedResult{Passed: len(targets) > 0, Measured: len(targets) > 0}
	m := &zapret2{}
	if slices.Contains(targets, "ytvideo") || slices.Contains(targets, "ytspeed") {
		if (slices.Contains(targets, "ytvideo") && host == "") || (slices.Contains(targets, "ytspeed") && player == "") {
			m.discoverVideoFor(address, video)
		}
		if host != "" {
			m.videoHost = host
		}
		if player != "" {
			m.videoJS = player
		}
		r.CDN, r.Player = m.videoHost, m.videoJS
	}
	for i, target := range targets {
		if report != nil {
			report(i, reportTarget(target, i))
		}
		row, detail, ok := m.checkTarget(address, target)
		r.Reasons = append(r.Reasons, reportTarget(target, i)+" · "+detail)
		r.Rows = append(r.Rows, row)
		r.Outcomes = append(r.Outcomes, ok)
		r.Passed = r.Passed && ok
	}
	return r
}

func (m *zapret2) invalidateProof(i int) {
	if i < 0 || m.strat[i].Proof == nil || !m.strat[i].Proof.Passed {
		return
	}
	p := *m.strat[i].Proof
	p.Checked, p.Passed = time.Now().UTC(), false
	m.strat[i].Proof = &p
	if err := saveJSON("zapret2.json", m.strat); err != nil {
		Log("ERROR", "zapret2: не удалось сохранить отзыв проверки: %v", err)
	}
}

func (m *zapret2) poolTestTable() Table {
	now := time.Now()
	rows := [][]string{{"Подтверждено резервов", fmt.Sprintf("%d из %d", len(m.poolSlots(m.index(m.running), now)), reservePoolTarget)}}
	if strictDiscord() {
		rows = append(rows, []string{"Допуск Discord", "Обязательны голос и стрим на одном устройстве за 24 часа. Проверка Gateway не подтверждает медиасеанс."})
	}
	if m.poolLastTrial != "" {
		rows = append(rows, []string{"Последнее испытание резерва", m.poolLastTrial})
	}
	if !cfgBool("zapret.reservePool", false) {
		rows = append(rows, []string{"Поиск резервов", "Выключен"})
	} else if !m.poolBusy && m.poolNext.After(now) && len(m.poolSlots(m.index(m.running), now)) < reservePoolTarget {
		rows = append(rows, []string{"Следующая попытка не раньше", m.poolNext.UTC().Format("15:04:05 UTC")})
	}
	if m.poolStatus != "" {
		rows = append(rows, []string{"Состояние поиска", m.poolStatus})
	}
	if m.poolSearchMetrics != "" {
		rows = append(rows, []string{"Очередь", m.poolSearchMetrics})
	}
	return Table{ID: "zapret-tests", Title: "Испытания zapret2", Rows: rows}
}

func (m *zapret2) poolNote(current int) string {
	if !cfgBool("zapret.reservePool", false) {
		return strings.TrimSpace("Поддержание трёх проверенных резервов выключено. " + m.poolSetupStatus)
	}
	wait := ""
	if !m.poolBusy && m.poolNext.After(time.Now()) && len(m.poolSlots(current, time.Now())) < reservePoolTarget {
		wait = "Следующая попытка не раньше " + m.poolNext.UTC().Format("15:04:05 UTC") + "."
	}
	return strings.TrimSpace(fmt.Sprintf("Подтверждено резервов: %d из 3. %s %s %s %s", len(m.poolSlots(current, time.Now())), m.poolStatus, wait, m.poolSearchMetrics, m.poolSetupStatus))
}

func (m *zapret2) installReserveBrowser() (string, error) {
	if Sim {
		return "Установка доступна на Linux-шлюзе", nil
	}
	if m.poolSetupBusy || m.poolBusy || m.screenWaiting || m.compareBusy {
		return "", fmt.Errorf("дождитесь окончания текущей операции с резервами")
	}
	m.poolSetupBusy = true
	m.poolSetupStatus = "Устанавливается испытательный браузер"
	workers.Go(func() {
		out, code := S.Run(30*time.Minute, reserveSetupScript, "sh", "-s")
		m.tk.Lock()
		defer m.tk.Unlock()
		m.poolSetupBusy = false
		m.poolNext = time.Time{}
		m.poolSetupStatus = "Испытательный браузер установлен"
		if code != 0 {
			m.poolSetupStatus = "Не удалось установить испытательный браузер"
			Log("ERROR", "Запуск установщика браузера: %s", firstLine(out))
		}
	})
	return "Установка начата. Результат появится под таблицей стратегий.", nil
}

func (m *zapret2) draftTable() Table {
	t := Table{Title: "Последний черновик ИИ", Cols: []string{"Профиль", "Шаги черновика", "Создан", "Исходная стратегия", "Состояние"}, Empty: "Черновик ещё не создан"}
	t.Note = m.poolDraftStatus
	if aiModel() == "" {
		t.Note = "Локальная модель не выбрана"
	} else if !cfgBool("zapret.reservePool", false) {
		t.Note = "Автоматическое пополнение трёх резервов выключено"
	}
	d, err := readLatestDraft()
	if err != nil {
		t.Empty = err.Error()
		return t
	}
	state := "Ожидает испытания"
	if d.FailureSince != 0 {
		state = "Последнее испытание не пройдено"
	}
	if m.poolDraftAttempt == d.SHA256+d.Created && m.poolDraftResult != "" {
		state = m.poolDraftResult
	}
	if m.poolDraftActive == d.SHA256+d.Created {
		state = "Испытание выполняется"
	}
	if !cfgBool("zapret.reservePool", false) {
		state = "Автоматическое испытание выключено"
	}
	if i := m.index(m.running); i >= 0 && d.Original != m.strat[i].Args {
		state = "Исходная стратегия изменилась"
	}
	for _, s := range m.strat {
		if s.Args == d.Args {
			state = "В списке стратегий · " + s.Last
			break
		}
	}
	t.Rows = [][]string{{"ИИ " + d.SHA256[:12], strings.Join(d.Steps, " + "), d.Created, d.Base, state}}
	return t
}

func (s *zStrategy) failureExpired(key string, passed bool, now time.Time) bool {
	if passed {
		s.FailureSince = 0
		s.FailureKey = ""
		return false
	}
	if s.FailureKey != key || s.FailureSince == 0 || now.Unix() < s.FailureSince {
		s.FailureKey = key
		s.FailureSince = now.Unix()
		return false
	}
	return now.Unix()-s.FailureSince > int64(s.failureWindow()/time.Second)
}
func (m *zapret2) canPrune(s zStrategy) bool {
	return len(m.strat) > 1 && s.Name != m.running && s.Name != m.want() && s.Name != cfg("zapret.picked", "")
}
func (m *zapret2) pruneExpired(names []string) {
	for _, name := range names {
		i := m.index(name)
		if i < 0 || m.strat[i].FailureSince == 0 || !m.canPrune(m.strat[i]) {
			continue
		}
		next := slices.Delete(slices.Clone(m.strat), i, i+1)
		if err := saveJSON("zapret2.json", next); err != nil {
			Log("ERROR", "zapret2: %v", err)
			return
		}
		m.strat = next
		Decide("INFO", "zapret2: удалена стратегия после повторной неудачной проверки: %s", name)
	}
}

func (s zStrategy) failureWindow() time.Duration {
	if s.Name == "ИИ "+draftHash(s.Args)[:12] {
		return time.Hour
	}
	return 72 * time.Hour
}

func (m *zapret2) updateDraftFailure(candidate zStrategy, key string, passed bool) {
	if !draftRequest.TryLock() {
		return
	}
	defer draftRequest.Unlock()
	d, err := readLatestDraft()
	if err != nil || d.Args != candidate.Args || d.SHA256 != draftHash(candidate.Args) {
		return
	}
	candidate.FailureSince, candidate.FailureKey = d.FailureSince, d.FailureKey
	if candidate.failureExpired(key, passed, time.Now()) && (m.index(candidate.Name) < 0 || m.canPrune(candidate)) {
		err = os.Remove(filepath.Join(DataDir, latestDraftFile))
	} else {
		d.FailureSince, d.FailureKey = candidate.FailureSince, candidate.FailureKey
		err = saveJSON(latestDraftFile, d)
	}
	if err != nil {
		Log("ERROR", "zapret2: сохранение результата черновика: %v", err)
	}
}
