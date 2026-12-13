package main

import (
	"fmt"
	"slices"
	"time"
)

// Called under tk. Only the final confirmed winner may change the live service.
func (m *zapret2) startComparison(request string) {
	if m.compareBusy || m.poolBusy || time.Now().Before(m.compareNext) {
		return
	}
	original := m.running
	current := m.index(original)
	if current < 0 {
		return
	}
	profiles := []zStrategy{m.strat[current]}
	for _, i := range m.recoveryIndices(current) {
		profiles = append(profiles, m.strat[i])
	}
	targets, video, key := m.targets(), cfg("zapret.reserveVideo", "jNQXAC9IVRw"), m.poolKey("")
	m.compareBusy = true
	m.compareStatus = "Начато сравнение в испытательной сети"
	workers.Go(func() {
		defer m.setProgress("compare", "", 0, 0)
		defer func() { m.tk.Lock(); m.compareBusy = false; m.tk.Unlock() }()
		valid := func() bool {
			return !m.stopping.Load() && cfgBool("zapret.enabled", true) && cfg("zapret.strategy", "") == "" && cfg("zapret.compareRequest", "") == request && m.running == original && key == m.poolKey("")
		}
		var baseline siteCheck
		scores := make([]int, len(profiles))
		var expired []string
		skipped := 0
		for round := 0; ; round++ {
			confirm := round >= len(profiles)
			idx := round
			if confirm {
				idx = bestCheckedProfile(scores, 0)
				if idx <= 0 {
					break
				}
			}
			p := profiles[idx]
			if confirm {
				m.setProgress("compare", "Подтверждение результата · "+p.Name, 0, 0)
			} else {
				m.setProgress("compare", "Сравнение стратегий · "+p.Name, round, len(profiles))
			}
			m.tk.Lock()
			if !valid() {
				m.tk.Unlock()
				return
			}
			if idx == 0 && !eligiblePoolArgs(p.Args) {
				baseline = m.check()
				if baseline.setupError != "" || baseline.total == 0 {
					m.compareNext = time.Now().Add(10 * time.Minute)
					m.compareStatus = baseline.summary()
					m.tk.Unlock()
					return
				}
				scores[0] = baseline.passed
				m.tk.Unlock()
				continue
			}
			m.compareStatus = fmt.Sprintf("Работает %s · проверяется %s (%d/%d)", original, p.Name, idx+1, len(profiles))
			m.tk.Unlock()
			// Only supported profile arguments may be executed by the isolated worker.
			var r isolatedResult
			if eligiblePoolArgs(p.Args) {
				r = isolatedProbe(p.Args, targets, video, true)
			} else {
				r.Detail = "Параметры профиля не поддерживаются изолированной проверкой"
			}
			m.tk.Lock()
			if !valid() {
				m.tk.Unlock()
				return
			}
			i := m.index(p.Name)
			if i < 0 || m.strat[i].Args != p.Args {
				scores[idx] = 0
				m.tk.Unlock()
				continue
			}
			check := siteCheck{total: len(targets), results: map[string]bool{}}
			if !r.Measured || len(r.Outcomes) != len(targets) || len(targets) == 0 || len(r.Rows) != len(targets) {
				scores[idx] = 0
				skipped++
				if r.Measured && !r.Passed && len(r.Outcomes) == 0 {
					m.strat[i].Last = r.Detail
					if m.strat[i].failureExpired(m.poolKey(p.Args), false, time.Now()) {
						expired = append(expired, p.Name)
					}
					m.invalidateProof(i)
					if err := saveJSON("zapret2.json", m.strat); err != nil {
						Log("ERROR", "zapret2: %v", err)
					}
				}
				if idx == 0 {
					m.compareStatus = "Сохранена стратегия " + original + " · " + r.Detail
					m.compareNext = time.Now().Add(10 * time.Minute)
					m.tk.Unlock()
					return
				}
				m.tk.Unlock()
				continue
			}
			for j, ok := range r.Outcomes {
				check.results[targets[j]] = ok
				if ok {
					check.passed++
				}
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
				Log("ERROR", "zapret2: %v", err)
			}
			if idx == 0 {
				baseline = check
				scores[idx] = check.passed
			} else if improvesTargets(baseline, check) {
				if confirm {
					scores[idx] = min(scores[idx], check.passed)
				} else {
					scores[idx] = check.passed
				}
			} else {
				scores[idx] = 0
			}
			if confirm && scores[idx] > 0 && bestCheckedProfile(scores, 0) == idx {
				if cfgBool("zapret.reservePool", false) && !slices.Contains(m.provenIndices(m.index(original), time.Now()), i) {
					scores[idx] = 0
					m.tk.Unlock()
					continue
				}
				if !m.apply(i) {
					m.apply(m.index(original))
					scores[idx] = 0
					m.tk.Unlock()
					continue
				}
				if err := setConfigValues(map[string]string{"zapret.picked": p.Name, "zapret.compareRequest": ""}); err != nil {
					m.apply(m.index(original))
					m.tk.Unlock()
					return
				}
				m.compareStatus = "Сравнение завершено · выбрана " + p.Name + " · " + check.summary()
				m.pruneExpired(expired)
				m.tk.Unlock()
				return
			}
			m.tk.Unlock()
		}
		m.tk.Lock()
		defer m.tk.Unlock()
		if valid() {
			if err := setCfg("zapret.compareRequest", ""); err != nil {
				return
			}
			m.compareStatus = "Сравнение завершено · сохранена " + original + " · " + baseline.summary()
			if skipped > 0 {
				m.compareStatus += fmt.Sprintf(" · без оценки: %d", skipped)
			}
			m.pruneExpired(expired)
		}
	})
}
