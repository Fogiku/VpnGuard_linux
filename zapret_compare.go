package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// All selection paths share one comparison. No worker may mutate the live
// service during scoring. Index zero is always the incumbent (empty on boot).
type strategyComparison struct {
	plan                                          screenPlan
	mediaNet                                      string
	profiles                                      []zStrategy
	targets                                       []string
	video, request, key, mode, installed, network string
	pool                                          bool
	recovery                                      *reserveRecovery
	base                                          siteCheck
}

func (m *zapret2) startComparison(request string, failure *siteCheck) {
	if !strategyEnabled() || m.compareBusy || m.screenWaiting || m.poolSetupBusy || m.poolBusy || m.stopping.Load() || time.Now().Before(m.compareNext) {
		return
	}
	running := active(zUnit)
	if !running {
		if failure != nil {
			m.compareStatus = "Служба остановлена. Повтор после восстановления"
			return
		}
		m.running, m.installedArgs, m.scopedRuntimeArgs = "", "", ""
		m.appProfiles = nil
	}
	current := m.index(m.running)
	if current < 0 && running {
		// A restart with no saved selection must not displace an unknown runtime.
		for i := range m.strat {
			if m.adoptRunning(i) {
				current = i
				break
			}
		}
		if current < 0 {
			m.compareStatus = "Работающая стратегия неизвестна. Выберите профиль вручную."
			m.setSt(1, false, "Требуется выбор стратегии", m.compareStatus)
			return
		}
	}
	c := strategyComparison{
		profiles: make([]zStrategy, 1), targets: m.targets(), video: cfg("zapret.reserveVideo", "jNQXAC9IVRw"),
		request: request, key: m.poolKey(""), mode: cfg("zapret.recoveryMode", "any"), installed: m.installedArgs,
		network: cfg("zapret.componentNetwork", ""), pool: cfgBool("zapret.reservePool", false),
	}
	c.plan = comparisonPlan(request)
	c.mediaNet = m.mediaNetwork()
	if c.plan&loadBits != 0 && readSearchHistory(c.mediaNet, time.Now()).loadPause(c.plan, time.Now()) {
		m.compareStatus = loadPauseNote
		if request != "" {
			if err := setCfg("zapret.compareRequest", ""); err != nil {
				m.compareStatus = err.Error()
			}
		}
		m.compareNext = time.Now().Add(time.Minute)
		return
	}
	if current >= 0 {
		c.profiles[0] = m.strat[current]
		if failure != nil {
			c.base = *failure
			c.recovery = &reserveRecovery{Original: draftHash(m.strat[current].Args)}
		}
	} else {
		m.running = ""
		m.setSt(1, false, "Изолированный подбор", "Ожидание двух проверок победителя")
	}
	if current < 0 {
		// Pool qualification requires a running baseline. Bootstrap from a double
		// measurement without declaring any of the candidates a proven reserve.
		network, now := m.mediaNetwork(), time.Now()
		for _, p := range m.strat {
			if p.mediaAllowed(network, now) {
				c.profiles = append(c.profiles, p)
			}
		}
	} else {
		for _, i := range m.recoveryIndices(current) {
			c.profiles = append(c.profiles, m.strat[i])
		}
	}
	if len(c.profiles) == 1 && strictDiscord() {
		m.compareStatus = discordMissing
		if current >= 0 {
			m.compareStatus = discordNoReserve
		}
		if request != "" {
			if err := setCfg("zapret.compareRequest", ""); err != nil {
				m.compareStatus = err.Error()
			} else if !Sim && current < 0 && strings.HasPrefix(request, "manual/") {
				lab := mod("strategies").(*strategyLab)
				msg, err := lab.enqueueLocked(m, "", false)
				if err != nil {
					m.compareStatus = err.Error()
				} else {
					m.compareStatus = msg + " · допуск требует проверки голоса и стрима"
				}
			}
		}
		if current < 0 {
			m.setSt(1, false, "Нужна проверка Discord", discordMissing)
		}
		return
	}
	m.compareBusy = true
	m.compareStatus = "Начато сравнение в испытательной сети"
	job := func() {
		defer func() {
			m.setProgress("compare", "", 0, 0)
			m.tk.Lock()
			m.compareBusy = false
			m.tk.Unlock()
		}()
		c.run(m)
	}
	if Sim && request == "" {
		// Deterministic simulator ticks, including startup, finish in one step.
		m.tk.Unlock()
		defer m.tk.Lock()
		job()
	} else if !workers.Go(job) {
		m.compareBusy = false
	}
}

// Caller holds tk. Recheck all inputs after every long-running isolated trial.
func (c *strategyComparison) valid(m *zapret2) bool {
	if c.plan != comparisonPlan(c.request) || c.mediaNet != m.mediaNetwork() {
		return false
	}
	if !strategyEnabled() || m.stopping.Load() || workers.Context().Err() != nil || !cfgBool("zapret.enabled", true) ||
		cfg("zapret.strategy", "") != "" || cfg("zapret.compareRequest", "") != c.request ||
		cfg("zapret.recoveryMode", "any") != c.mode || c.pool != cfgBool("zapret.reservePool", false) ||
		c.network != cfg("zapret.componentNetwork", "") || m.running != c.profiles[0].Name ||
		m.installedArgs != c.installed || c.key != m.poolKey("") {
		return false
	}
	for _, p := range c.profiles {
		if p.Name != "" {
			if i := m.index(p.Name); i < 0 || m.strat[i].Args != p.Args {
				return false
			}
		}
	}
	return true
}

func (c *strategyComparison) run(m *zapret2) {
	m.tk.Lock()
	defer m.tk.Unlock()
	original := c.profiles[0].Name
	boot := original == ""
	scores := make([]int, len(c.profiles))
	var expired []string
	var skipped int
	if !c.valid(m) {
		m.compareStatus = "Условия сравнения изменились"
		return
	}
	if c.recovery != nil {
		if err := c.recovery.save("Начата проверка резерва", ""); err != nil {
			m.compareStatus = err.Error()
			return
		}
	}
	for round := 0; ; round++ {
		confirm := round >= len(scores)
		idx := round
		if confirm {
			idx = bestCheckedProfile(scores, 0)
			if idx <= 0 {
				break
			}
		}
		if idx == 0 && (boot || c.recovery != nil) {
			scores[0] = c.base.passed
			continue
		}
		p := c.profiles[idx]
		if confirm {
			m.setProgress("compare", "Подтверждение результата · "+p.Name, 0, 0)
		} else {
			m.setProgress("compare", "Сравнение стратегий · "+p.Name, round, len(scores))
		}
		m.compareStatus = fmt.Sprintf("Проверяется %s (%d/%d)", p.Name, idx+1, len(scores))
		var check siteCheck
		if idx == 0 && !eligiblePoolArgs(p.Args) {
			// A pinned custom incumbent is observed in place, never restarted for a test.
			check = m.check()
			if check.setupError != "" || check.total == 0 {
				m.comparisonError(check.summary(), false)
				return
			}
		} else {
			r := isolatedResult{Detail: "Профиль не поддерживается изолированной проверкой"}
			plan := c.plan
			if idx == 0 || plan != 0 && m.strat[m.index(p.Name)].recentNetwork(c.mediaNet, plan, time.Now()) {
				plan = 0
			}
			if eligiblePoolArgs(p.Args) {
				m.tk.Unlock()
				r = candidateProbe(workers.Context(), p.Args, c.targets, c.video, "", plan)
				m.tk.Lock()
			}
			if !c.valid(m) {
				m.compareStatus = "Условия сравнения изменились, результат отменён"
				return
			}
			i := m.index(p.Name)
			var ok bool
			check, ok = isolatedSiteCheck(r, c.targets)
			if !ok {
				scores[idx] = 0
				skipped++
				// A measured startup failure counts toward retention. A missing
				// lab, malformed result or cancellation is never a failed trial.
				if r.Measured && !r.Passed && len(r.Outcomes) == 0 && len(r.Rows) == 0 {
					m.strat[i].Last = r.Detail
					if m.strat[i].failureExpired(m.poolKey(p.Args), false, time.Now()) {
						expired = append(expired, p.Name)
					}
					m.invalidateProof(i)
					if err := saveJSON("zapret2.json", m.strat); err != nil {
						m.comparisonError(err.Error(), boot)
						return
					}
				}
				if idx == 0 {
					m.comparisonError(r.Detail, false)
					return
				}
				if c.recovery != nil {
					c.recovery.Attempts = append(c.recovery.Attempts, reserveAttempt{draftHash(p.Args), r.Detail})
				}
				if !r.Measured && !confirm && eligiblePoolArgs(p.Args) {
					m.comparisonError(r.Detail, boot)
					if c.recovery != nil {
						if err := c.recovery.save(m.compareStatus, ""); err != nil {
							Log("ERROR", "zapret2: %v", err)
						}
					}
					return
				}
				continue
			}
			if plan != 0 {
				m.strat[i].Screen = newScreenReport(m.strat[i], c.mediaNet, plan|screenSites, r, c.targets)
			}
			why := "Проверка кандидата без потери работающих целей"
			if idx == 0 {
				why = "Контроль действующего профиля"
			} else if confirm {
				why = "Повтор результата перед выбором"
			}
			if err := rememberSearch(c.mediaNet, observeSearch(p, "compare", plan|screenSites, r, c.targets, why, time.Now()), strategySteps(c.profiles[0].Args)); err != nil {
				Log("WARN", "Сравнение: %v", err)
			}
			if plan&loadBits != 0 && r.Screen != nil && !r.Screen.good() {
				m.tk.Unlock()
				paused := m.controlLoad(workers.Context(), c.mediaNet, plan|screenSites, directLoad)
				m.tk.Lock()
				if !c.valid(m) {
					m.compareStatus = "Условия сравнения изменились"
					return
				}
				if paused {
					m.compareStatus = loadPauseNote
					return
				}
				i = m.index(p.Name)
			}
			m.storeReport(i, r.Rows, check)
			m.strat[i].Last = check.summary()
			if m.strat[i].failureExpired(m.poolKey(p.Args), check.passed == check.total, time.Now()) {
				expired = append(expired, p.Name)
			}
			if check.passed < check.total {
				m.invalidateProof(i)
			}
			if err := saveJSON("zapret2.json", m.strat); err != nil {
				m.comparisonError(err.Error(), boot)
				return
			}
		}
		if idx > 0 && c.plan != 0 && !m.strat[m.index(p.Name)].recentNetwork(c.mediaNet, c.plan, time.Now()) {
			scores[idx] = 0
			skipped++
			if c.recovery != nil {
				c.recovery.Attempts = append(c.recovery.Attempts, reserveAttempt{draftHash(p.Args), "Сетевые этапы не подтверждены"})
			}
			continue
		}
		if idx == 0 {
			c.base = check
			scores[0] = check.passed
			continue
		}
		if c.recovery != nil && !confirm {
			c.recovery.Attempts = append(c.recovery.Attempts, reserveAttempt{draftHash(p.Args), check.summary()})
		}
		if !boot && !improvesTargets(c.base, check) || c.pool && check.passed < check.total {
			scores[idx] = 0
			continue
		}
		if !confirm {
			scores[idx] = check.passed
			continue
		}
		scores[idx] = min(scores[idx], check.passed)
		if scores[idx] == 0 || bestCheckedProfile(scores, 0) != idx {
			continue
		}
		i := m.index(p.Name)
		if !m.strat[i].mediaAllowed(m.mediaNetwork(), time.Now()) {
			scores[idx] = 0
			continue
		}
		if !boot && c.pool && !slices.Contains(m.provenIndices(m.index(original), time.Now()), i) {
			scores[idx] = 0
			continue
		}
		if err := c.commit(m, i); err != nil {
			m.comparisonError(err.Error(), boot)
			if c.recovery != nil {
				if e := c.recovery.save(m.compareStatus, ""); e != nil {
					Log("ERROR", "zapret2: %v", e)
				}
			}
			return
		}
		m.compareStatus = "После двух изолированных проверок выбрана " + p.Name + " · " + check.summary()
		m.retryAt = time.Time{}
		m.checkedAt = time.Time{}
		m.fails = 0
		if Sim {
			m.recordHealth(check, m.compareStatus)
		} else {
			m.setSt(1, !boot && m.Status().Up, "Ожидание проверки на шлюзе", m.compareStatus)
			requestRefresh(m)
		}
		m.pruneExpired(expired)
		Decide("INFO", "zapret2: %s → %s", original, m.compareStatus)
		Emit("routes.changed", "zapret")
		return
	}
	if boot {
		m.comparisonError("Нет подтверждённой стратегии. Проверьте испытательную сеть и список кандидатов.", true)
		return
	}
	m.compareStatus = "Сравнение завершено · сохранена " + original + " · " + c.base.summary()
	if skipped > 0 {
		m.compareStatus += fmt.Sprintf(" · без оценки: %d", skipped)
	}
	if c.recovery != nil {
		if err := c.recovery.save(m.compareStatus, ""); err != nil {
			m.compareStatus = err.Error()
		}
		m.recordHealth(c.base, m.compareStatus)
	} else if err := setConfigValues(map[string]string{"zapret.compareRequest": "", "zapret.picked": original}); err != nil {
		m.compareStatus = err.Error()
	}
	m.pruneExpired(expired)
}

func isolatedSiteCheck(r isolatedResult, targets []string) (siteCheck, bool) {
	if !r.Measured || len(targets) == 0 || len(r.Outcomes) != len(targets) || len(r.Rows) != len(targets) {
		return siteCheck{}, false
	}
	check := siteCheck{total: len(targets), results: make(map[string]bool, len(targets))}
	for j, ok := range r.Outcomes {
		check.results[targets[j]] = ok
		if ok {
			check.passed++
		}
	}
	return check, true
}
func (m *zapret2) comparisonError(reason string, boot bool) {
	if reason == "" {
		reason = "Испытание недоступно"
	}
	m.compareStatus = reason
	if boot {
		m.retryAt = time.Now().Add(time.Duration(max(1, cfgInt("zapret.retryMin", 120))) * time.Minute)
		m.setSt(2, false, "Нет рабочей стратегии", reason)
	} else {
		m.compareNext = time.Now().Add(10 * time.Minute)
	}
	Decide("WARN", "zapret2: %s", reason)
}

// Only the confirmed winner reaches the managed unit. Keep scoped lists until
// the config commit succeeds so rollback can restore the exact previous args.
func (c *strategyComparison) commit(m *zapret2, i int) error {
	if !applyMu.TryLock() {
		return errors.New("применяются сетевые изменения")
	}
	defer applyMu.Unlock()
	release, err := beginNetworkChange()
	if err != nil {
		return err
	}
	defer release()
	if !c.valid(m) {
		return errors.New("условия применения изменились")
	}
	if i >= 0 && i < len(m.strat) && c.plan != 0 && !m.strat[i].recentNetwork(c.mediaNet, c.plan, time.Now()) {
		return errors.New("повторите сетевую проверку кандидата")
	}
	if i < 0 || i >= len(m.strat) || !m.strat[i].mediaAllowed(m.mediaNetwork(), time.Now()) {
		return errors.New(discordMissing)
	}
	previous := c.profiles[0].Name
	runtime := m.scopedRuntimeArgs
	if runtime == "" {
		runtime = m.installedArgs
	}
	raw, readErr := S.ReadFile(zArgs)
	if previous != "" && (readErr != nil || strings.TrimSpace(raw) != runtime || !active(zUnit)) || previous == "" && active(zUnit) {
		return errors.New("состояние рабочей службы изменилось")
	}
	scoped := m.scopedRuntimeArgs
	p := m.strat[i]
	if !m.applyZapretArgs(p.Name, p.Args) {
		err = errors.New(m.startErr)
	} else if !Sim && cfgBool(strictQueueKey, false) && zapretQueueOwner() == "" {
		err = errors.New("нет обработчика очереди 200 после запуска")
	} else if c.recovery != nil {
		err = c.recovery.save("Резерв принят", p.Name)
	} else {
		err = setConfigValues(map[string]string{"zapret.picked": p.Name, "zapret.compareRequest": ""})
	}
	if err == nil {
		m.appProfiles = nil
		if !Sim {
			pruneZapretLists(p.Args)
		}
		return nil
	}
	if previous == "" {
		m.running, m.installedArgs = "", ""
		err = errors.Join(err, stopManagedUnit(zUnit))
		if readErr == nil {
			err = errors.Join(err, S.WriteFile(zArgs, raw, 0644))
		}
	} else if !m.applyZapretArgs(previous, runtime) {
		m.setSt(2, false, "Не удалось восстановить исходную стратегию", m.startErr)
		err = errors.Join(err, errors.New(m.startErr))
	} else {
		m.installedArgs, m.scopedRuntimeArgs = c.installed, scoped
	}
	return err
}
