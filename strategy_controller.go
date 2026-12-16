package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	candidateBudgetKey  = "strategies.budget"
	maxHourlyCandidates = 120
)

func hourlyCandidateBudget() int {
	return min(maxHourlyCandidates, max(1, cfgInt(candidateBudgetKey, maxHourlyCandidates)))
}

// All scheduler state, the catalogue and proof invalidation share zapret2.tk.
// Workers receive immutable snapshots and never apply the profile under test.
type strategyController struct {
	checkRTC             bool
	book                 *strategyLedger
	cancel               context.CancelFunc
	started, prepareNext time.Time
	task, reason         string
	depth                int
}
type strategyTask struct {
	kind, why string
	record    *strategyRecord
}

func (c *strategyController) stop() {
	if c.cancel != nil {
		c.cancel()
	}
}
func strategyTools() string {
	var stamp string
	for _, path := range []string{"/opt/zapret2/nfq2/nfqws2", "/opt/zapret2/lua/zapret-antidpi.lua", "/opt/zapret2/blockcheck2.sh", "/opt/vpnguard-reserve/blockcheck-v1.0.9/blockcheck2.sh", "/opt/vpnguard-reserve/browsers", "/usr/bin/curl"} {
		if info, err := os.Stat(path); err == nil {
			stamp += fmt.Sprintf("/%d-%d", info.Size(), info.ModTime().UnixNano())
		}
	}
	return draftHash(stamp)[:16]
}
func strategyPrerequisites() bool {
	for _, file := range []string{"/opt/vpnguard-reserve/bin/python", "/opt/vpnguard-reserve/browsers", "/usr/bin/xvfb-run", "/usr/bin/curl"} {
		if _, err := os.Stat(file); err != nil {
			return false
		}
	}
	for _, name := range []string{"udhcpc", "nft", "ip", "nslookup", "unshare"} {
		if _, err := exec.LookPath(name); err != nil {
			return false
		}
	}
	for _, root := range []string{"/opt/zapret2", "/opt/vpnguard-reserve/blockcheck-v1.0.9"} {
		_, e := os.Stat(root + "/blockcheck2.sh")
		_, f := os.Stat(root + "/mdig/mdig")
		_, g := os.Stat(root + "/blockcheck2.d/custom/10-list.sh")
		if e == nil && f == nil && g == nil {
			return true
		}
	}
	return false
}
func (m *zapret2) syncLedger(b *strategyLedger, now time.Time) bool {
	changed := false
	rtc := rtcConfig()
	current := m.index(m.running)
	slots := m.poolSlots(current, now)
	for i, p := range m.strat {
		if !eligiblePoolArgs(p.Args) {
			continue
		}
		r := b.Rows[draftHash(p.Args)]
		if r == nil {
			if i != current && !p.Qualified && (p.Proof == nil || !p.Proof.Passed) {
				continue
			}
			r = b.add(p, "Сохранённая", "Проверка ранее использовавшегося профиля", now)
			changed = true
		}
		if r.Status != activeState && r.Status != verifiedState && r.Status != reserveState {
			continue
		}
		if r.Result == testPass && (rtc.Enabled && r.RTCScope != rtc.scope() || p.Proof == nil || !p.Proof.Passed || p.Proof.Key != m.poolKey(p.Args)) && r.Next.After(now) {
			r.Next = now
			changed = true
		}
		to := verifiedState
		if i == current {
			to = activeState
		} else if slices.Contains(slots, i) {
			to = reserveState
		}
		if r.Status != to {
			b.move(r, to, "Обновление состава резерва", now)
			changed = true
		}
	}
	return changed
}
func (m *zapret2) schedule(b *strategyLedger, now time.Time) strategyTask {
	c := &m.controller
	c.depth = 0
	if task := b.rtcTask(rtcConfig(), now, c.checkRTC); task.kind != "" || task.why != "" {
		return task
	}
	if b.Signature == "" || (cfgBool("strategies.monitor", true) && !now.Before(b.NextBaseline)) {
		return strategyTask{"Диагностика", "Проверка доступности без обработки", nil}
	}
	current := m.index(m.running)
	protected := map[string]bool{}
	if current >= 0 {
		protected[diversityKey(m.strat[current].Args)] = true
	}
	slots := m.poolSlots(current, now)
	for _, i := range slots {
		protected[diversityKey(m.strat[i].Args)] = true
	}
	rows := b.ordered()
	if cfgBool("strategies.recheck", true) {
		if rtcConfig().Enabled {
			for _, r := range rows {
				if now.Before(r.Next) {
					continue
				}
				if (r.Source == "Сохранённая" && r.Status == candidateState) || (r.Status == activeState && r.RTCScope != rtcConfig().scope()) {
					return strategyTask{"Перепроверка", "Проверка существующего профиля", r}
				}
			}
		}
		for _, r := range rows {
			if r.Status == archivedState || r.Status == rejectedState || r.Status == candidateState || r.Status == testingState {
				continue
			}
			if now.Before(r.Next) && (r.Success.IsZero() || now.Sub(r.Success) < verificationPeriod() || r.Status == retryState || r.Status == problemState || r.Result == testUnclear || r.Result == testError) {
				continue
			}
			return strategyTask{"Перепроверка", r.Status, r}
		}
	}
	if !cfgBool("strategies.refill", true) || len(slots) >= reserveTarget() {
		return strategyTask{}
	}
	if !now.Before(b.Reset) {
		b.Reset = now.Add(time.Hour)
		b.Used = 0
	}
	if now.Before(m.poolNext) {
		return strategyTask{why: "Ожидание следующего цикла поиска"}
	}
	if b.Used >= hourlyCandidateBudget() {
		m.poolNext = b.Reset
		return strategyTask{why: "Часовой лимит новых кандидатов"}
	}
	for _, r := range rows {
		if r.Status == candidateState && !now.Before(r.Next) && (cfgBool("strategies.search", true) || r.Source == "Сохранённая") {
			return strategyTask{"Проверка", r.Reason, r}
		}
	}
	if !cfgBool("strategies.search", true) {
		return strategyTask{why: "Поиск выключен"}
	}
	if !now.Before(b.NextDiscovery) {
		return strategyTask{"blockcheck2", "Поиск по результатам базовой диагностики", nil}
	}
	var candidates []searchChoice
	seen := map[string]bool{}
	add := func(p zStrategy, why string) {
		if seen[p.Args] || !eligiblePoolArgs(p.Args) || protected[diversityKey(p.Args)] {
			return
		}
		if r := b.Rows[draftHash(p.Args)]; r != nil && !((r.Status == archivedState || r.Status == rejectedState) && r.Epoch < b.Epoch) {
			return
		}
		seen[p.Args] = true
		candidates = append(candidates, searchChoice{profile: p, reason: why})
	}
	b.rtcChoices(rtcConfig(), add, now)
	h := readSearchHistory(m.mediaNetwork(), now)
	tried := map[string]bool{}
	for _, r := range rows {
		if r.Epoch == b.Epoch {
			tried[strategySteps(r.Args)] = true
		}
	}
	parent := ""
	if recent := h.recentCandidateFailure(now); recent != nil {
		if j, ok := readJoint(recent.Method); ok {
			parent = draftHash(j.profile().Args)[:12]
		}
		for _, choice := range h.jointNext(fullPlan, tried, recent) {
			add(choice.profile, choice.reason)
		}
	}
	for _, p := range b.suggested() {
		add(p, "Результат blockcheck2")
	}
	if d, err := readLatestDraft(); err == nil && (current < 0 || m.strat[current].Args == d.Original) {
		add(zStrategy{Name: "ИИ " + draftHash(d.Args)[:12], Args: d.Args}, "Локальный черновик ИИ")
	}
	for _, option := range m.searchQueue(current, now, loadSearch(m.poolKey(m.installedArgs), now), readArmPool(m.armFile()).assemblies(now)...) {
		add(option.profile, option.reason)
	}
	c.depth = len(candidates)
	if len(candidates) == 0 {
		m.poolNext = now.Add(10 * time.Minute)
		return strategyTask{why: "Нет новых вариантов для этой сети"}
	}
	pick := candidates[0]
	if pick.reason == "" {
		pick.reason = "Другой набор механизмов обработки"
	}
	source := "Каталог и опыт"
	if strings.HasPrefix(pick.reason, "Discord RTC") {
		source = "Discord RTC"
	} else if strings.Contains(pick.reason, "blockcheck2") {
		source = "blockcheck2"
	} else if strings.Contains(pick.reason, "ИИ") {
		source = "ИИ"
	}
	r := b.add(pick.profile, source, pick.reason, now)
	if source == "Discord RTC" {
		v, _ := parseRTC(pick.profile.Args)
		r.Parent = draftHash(v.base)[:12]
	}
	if parent != "" && source == "Каталог и опыт" {
		if _, ok := readJoint(pick.profile.Name); ok {
			r.Parent = parent
		}
	}
	if r.Epoch != b.Epoch {
		r.Epoch = b.Epoch
		r.Retries = 0
		b.move(r, candidateState, "Изменение сети или инструментов", now)
	}
	return strategyTask{"Проверка", pick.reason, r}
}

func (m *zapret2) runController(l *strategyLab, now time.Time) {
	c := &m.controller
	manual := (c.checkRTC || c.task == rtcBaseline) && rtcConfig().Enabled
	if Sim || (!manual && (!automationEnabled() || !optimizerAllowsAutomatic())) || m.stopping.Load() || !cfgBool("zapret.enabled", true) {
		c.stop()
		return
	}
	if m.poolBusy || m.screenWaiting || m.compareBusy || m.poolSetupBusy || now.Before(m.queuePressureUntil) || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return
	}
	m.load()
	if _, err := os.Stat("/opt/zapret2/nfq2/nfqws2"); err != nil {
		m.poolStatus = "Не установлен nfqws2"
		return
	}
	if !strategyPrerequisites() {
		if !now.Before(c.prepareNext) {
			c.prepareNext = now.Add(6 * time.Hour)
			_, _ = m.installReserveBrowser()
		}
		m.poolStatus = m.poolSetupStatus
		return
	}
	scope := m.mediaNetwork()
	if c.book == nil || c.book.Scope != scope {
		b, err := readLedger(scope, now)
		if err != nil {
			m.poolStatus = err.Error()
			return
		}
		c.book = b
		m.poolNext = b.Pause
	}
	b := c.book
	stamp := strategyTools()
	if !strings.HasPrefix(b.Tools, stamp+" ") && b.Tools != "" {
		b.Signature, b.Pending, b.Tools = "", "", ""
		b.NextDiscovery = time.Time{}
		b.Epoch++
		b.RTCNext = time.Time{}
		for _, r := range b.Rows {
			if r.Status == verifiedState || r.Status == reserveState || r.Status == activeState {
				r.Next = now
			}
		}
	}
	if m.syncLedger(b, now) {
		if err := b.save(); err != nil {
			m.poolStatus = err.Error()
			return
		}
	}
	if now.Before(b.Pause) && (!manual || now.Sub(c.started) < 30*time.Second) {
		return
	}
	if !zapretTrialMu.TryLock() {
		return
	}
	task := m.schedule(b, now)
	rtc := rtcConfig()
	held := now.Before(b.RTCHold) || now.Before(b.RateUntil)
	if task.kind == rtcBaseline {
		c.checkRTC = false
	}
	if task.kind == "" {
		zapretTrialMu.Unlock()
		m.poolStatus = task.why
		if m.poolStatus == "" {
			m.poolStatus = "Нет срочных задач"
		}
		return
	}
	var p zStrategy
	ref := ""
	if r := task.record; r != nil {
		if task.kind == "Проверка" {
			b.Used++
		}
		p = zStrategy{Name: r.Name, Args: r.Args}
		if i := m.index(m.running); i >= 0 && m.strat[i].Args != p.Args && eligiblePoolArgs(m.strat[i].Args) {
			ref = m.strat[i].Args
		}
		if ref == "" {
			for _, i := range m.provenIndices(-1, now) {
				if m.strat[i].Args != p.Args {
					ref = m.strat[i].Args
					break
				}
			}
		}
		b.begin(r, now)
	} else {
		b.note(now, task.kind, "", testingState, task.why)
	}
	if err := b.save(); err != nil {
		zapretTrialMu.Unlock()
		c.book = nil
		m.poolStatus = err.Error()
		return
	}
	ctx, cancel := context.WithTimeout(workers.Context(), 30*time.Minute)
	c.cancel, c.started, c.task, c.reason = cancel, now, strings.TrimSpace(task.kind+" "+p.Name), task.why
	m.poolBusy = true
	m.poolStatus = c.task
	l.setSt(0, false, c.task, c.reason)
	video, targets := cfg("zapret.reserveVideo", "jNQXAC9IVRw"), screenTargets(fullPlan)
	running := m.running
	cleanup := func() { cancel(); c.cancel = nil; c.task = ""; m.poolBusy = false; zapretTrialMu.Unlock() }
	if !workers.Go(func() {
		var report isolatedResult
		var q qualification
		tools := b.Tools
		switch task.kind {
		case rtcBaseline:
			r := rtcReport{Status: testError, Code: "TEST_ENVIRONMENT_ERROR"}
			if ensureRTC(ctx) {
				r = rtc.run(ctx, zStrategy{}, true)
			}
			r.Scope, r.Name, r.Kind, r.ID = rtc.scope(), rtcBaseline, "baseline", rand.Text()
			report.RTC = &r
		case "Диагностика":
			nf, code := S.Run(4*time.Second, "", "/opt/zapret2/nfq2/nfqws2", "--version")
			curl, _ := S.Run(4*time.Second, "", "curl", "--version")
			browser, _ := S.Run(4*time.Second, "", "/opt/vpnguard-reserve/bin/python", "-m", "playwright", "--version")
			if code == 0 && strings.TrimSpace(nf) != "" {
				tools = stamp + " " + firstLine(strings.TrimSpace(nf)) + " · " + firstLine(curl) + " · Playwright " + firstLine(browser)
				report = strategyDiagnostic(ctx, false)
			} else {
				report.Detail = "Не удалось проверить версию nfqws2"
			}
		case "blockcheck2":
			report = strategyDiagnostic(ctx, true)
		default:
			round := 0
			q = qualifyProfile(ctx, p, ref, targets, video, func(ctx context.Context, args string, t []string, v, base string, plan screenPlan) isolatedResult {
				if ctx.Err() != nil {
					return isolatedResult{Detail: "Задача остановлена"}
				}
				label := "Контрольный профиль"
				if args == p.Args {
					round++
					label = fmt.Sprintf("Полная проверка %d/2", round)
				}
				m.tk.Lock()
				c.reason = label + " · " + task.why
				m.tk.Unlock()
				return candidateProbe(ctx, args, t, v, base, plan)
			})
			if rtc.Enabled && !held && q.result == testPass {
				m.tk.Lock()
				c.reason = "Discord RTC · " + p.Name
				m.tk.Unlock()
				rtc.qualify(ctx, p, &q, rtc)
			}
		}
		m.tk.Lock()
		defer m.tk.Unlock()
		defer cleanup()
		at := time.Now().UTC()
		b.Pause = at.Add(30 * time.Second)
		if ctx.Err() != nil || (!manual && (!automationEnabled() || !optimizerAllowsAutomatic())) || rtc != rtcConfig() || !cfgBool("zapret.enabled", true) || m.stopping.Load() || scope != m.mediaNetwork() || stamp != strategyTools() || m.running != running {
			m.poolStatus = "Задача остановлена без изменения допуска"
			if r := task.record; r != nil {
				b.move(r, r.Before, m.poolStatus, at)
				r.Next = at
			}
			b.note(at, c.task, testingState, testSkipped, m.poolStatus)
		} else if task.kind == rtcBaseline {
			b.keepRTC(*report.RTC, at)
			m.poolStatus = rtcBaseline + " · " + report.RTC.Status + " " + report.RTC.Code
			b.note(at, rtcBaseline, testingState, report.RTC.Status, report.RTC.Code)
		} else if task.kind == "Диагностика" {
			b.Tools = tools
			b.Control = report.Detail
			if report.Measured && b.baseline(report.Screen, at) {
				b.NextBaseline = at.Add(3 * time.Hour)
				if b.Pending != "" {
					b.NextBaseline = at.Add(10 * time.Minute)
				}
				m.poolStatus = "Базовый замер завершён"
			} else {
				b.Pause = at.Add(retryPeriod())
				m.poolStatus = "Нет достоверного контрольного замера · " + report.Detail
			}
			b.note(at, c.task, testingState, "", m.poolStatus)
		} else if task.kind == "blockcheck2" {
			b.Suggestions, b.Direct, b.Discovery = report.Suggestions, report.Direct, report.Detail
			b.NextDiscovery = at.Add(24 * time.Hour)
			if !report.Measured {
				b.NextDiscovery = at.Add(6 * time.Hour)
			}
			m.poolStatus = report.Detail
			b.note(at, c.task, testingState, "", report.Detail)
		} else {
			m.recordQualification(b, task.record, p, q, targets, at)
		}
		m.poolNext = b.Pause
		if err := b.save(); err != nil {
			m.poolStatus = err.Error()
			c.book = nil
		}
		if strategyEnabled() {
			l.setSt(0, false, "Ожидание", m.poolStatus)
		}
	}) {
		cleanup()
		c.book = nil
	}
}
func (m *zapret2) recordQualification(b *strategyLedger, r *strategyRecord, p zStrategy, q qualification, targets []string, at time.Time) {
	i := slices.IndexFunc(m.strat, func(s zStrategy) bool { return s.Args == p.Args })
	r.Traces = nil
	r.Tools = b.Tools
	var stages map[string]string
	focus := ""
	if q.result == testPass && (len(q.samples) != 2 || verdict(q.samples[0], targets) != testPass || verdict(q.samples[1], targets) != testPass) {
		q.result, q.detail = testError, "Отсутствуют две независимые полные проверки"
	}
	rtc := rtcConfig()
	r.RTCVerified = false
	r.Web = len(q.samples) == 2 && verdict(q.samples[0], targets) == testPass && verdict(q.samples[1], targets) == testPass
	if r.Web {
		if q.result == testPass {
			rtc.admit(p, &q)
		}
		r.RTCScope, r.RTCVerified, r.RTCID, r.RTCResult = rtc.scope(), q.rtcVerified, "", "NOT_TESTED"
	}
	for _, s := range q.rtc {
		s.Strategy, s.Name, s.Kind = draftHash(p.Args), p.Name, r.Before
		b.keepRTC(s, at)
		r.RTCID, r.RTCResult = s.ID, s.verdict()
	}
	for idx, sample := range q.samples {
		sample.SiteOutcomes = sample.Outcomes
		sample.Passed = verdict(sample, targets) == testPass
		sample.Common = q.result == testUnclear || q.result == testError
		o := observeSearch(p, "reserve", fullPlan, sample, targets, r.Reason, at)
		if r.Web && rtc.Enabled && idx == len(q.samples)-1 {
			switch {
			case r.RTCVerified:
				o.Checks["dc_rtc"] = "ok"
			case r.RTCResult == testFail:
				o.Checks["dc_rtc"] = "fail"
				o.Focus = "rtc"
				o.Stats += " · RTC " + q.rtc[len(q.rtc)-1].Code
				o.Verdict = "observed"
			default:
				o.Verdict = "unknown"
			}
		}
		stages = o.Checks
		focus = o.Focus
		if !sample.Measured {
			o.Verdict = "unknown"
		}
		if err := rememberSearch(b.Scope, o, ""); err != nil {
			Log("ERROR", "Журнал испытаний: %v", err)
		}
		if cfgBool("strategies.details", true) {
			r.Traces = sample.qualificationTraces(targets, at)
			if !sample.Passed {
				for j, ok := range sample.Outcomes {
					if !ok && j < len(sample.Reasons) {
						q.detail += " · " + sample.Reasons[j]
						break
					}
				}
			}
		}
		p.Screen = newScreenReport(p, b.Scope, fullPlan, sample, targets)
		if sample.BrowserDetail != "" {
			q.detail += " · " + sample.BrowserDetail
		}
		if i >= 0 {
			m.strat[i].Screen = p.Screen
		}
	}
	if q.result == testPass {
		next := slices.Clone(m.strat)
		if i < 0 {
			if m.index(p.Name) >= 0 {
				p.Name += " " + draftHash(p.Args)[:8]
				r.Name = p.Name
			}
			next = append(next, p)
			i = len(next) - 1
		}
		next[i].Qualified = true
		next[i].FailureSince = 0
		next[i].Proof = &reserveProof{Key: m.poolKey(p.Args), Checked: at, Passed: true}
		next[i].Last = "Две полные проверки пройдены · " + r.coverage(rtc)
		if err := saveJSON("zapret2.json", next); err != nil {
			q.result = testError
			q.detail = err.Error()
		} else {
			m.strat = next
		}
	} else if q.result == testFail {
		m.invalidateProof(i)
	}
	if q.result == testError {
		b.Pause = at.Add(retryPeriod())
		if r.Uncertain >= 2 {
			b.Pause = at.Add(time.Hour)
		}
	}
	if q.result == testUnclear {
		b.Pause = at.Add(time.Minute)
	}
	r.History = append(r.History, qualificationHistory{at, q.result, b.Tools, stages})
	if len(r.History) > 32 {
		r.History = r.History[len(r.History)-32:]
	}
	b.finish(r, q.result, q.detail, at)
	if q.result == testPass || q.result == testFail {
		score := 0
		if q.result == testPass {
			score = 1
		}
		m.learnResult(p.Args, "reserve_browser_90s", score, 1, q.result, focus)
	}
	m.syncLedger(b, at)
	m.poolStatus = r.Name + " · " + q.result + " · " + q.detail
	m.poolLastTrial = m.poolStatus
}
