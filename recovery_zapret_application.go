package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

func (m *zapret2) SearchRecoveryApplication(ctx context.Context, req RecoveryApplicationSearchRequest) (RecoveryApplicationSearchResult, error) {
	if Sim || !cfgBool("zapret.enabled", true) || !m.tk.TryLock() {
		return RecoveryApplicationSearchResult{}, errors.New("zapret2 недоступен или занят")
	}
	current := m.index(m.running)
	if current < 0 || m.poolBusy || m.poolSetupBusy || m.compareBusy || m.stopping.Load() {
		m.tk.Unlock()
		return RecoveryApplicationSearchResult{}, errors.New("испытательный ресурс zapret2 занят")
	}
	original := m.strat[current]
	network := m.poolKey("")
	previous := recoveryApplicationSearchView()[req.Context]
	var candidates []zStrategy
	for _, strategy := range searchCatalog(m.strat) {
		if strategy.Args != original.Args && eligiblePoolArgs(strategy.Args) &&
			(req.Target.Transport != "quic" || strings.Contains(strategy.Args, "--payload=quic_initial")) {
			candidates = append(candidates, strategy)
		}
	}
	if len(candidates) == 0 {
		m.tk.Unlock()
		return RecoveryApplicationSearchResult{}, errors.New("нет совместимых профилей в каталоге")
	}
	now := time.Now().Unix()
	sort.SliceStable(candidates, func(i, j int) bool {
		score := func(s zStrategy) float64 {
			past := previous.Trials[draftHash(s.Args)]
			if now-past.At > 86400 || now < past.At {
				return 0.5
			}
			return float64(past.Passed+1) / float64(past.Attempts+2)
		}
		return score(candidates[i]) > score(candidates[j])
	})
	candidate := candidates[0]
	if len(candidates) > 1 && draftHash(candidate.Args) == previous.Strategy && previous.Outcome != "applied" {
		candidate = candidates[1]
	}
	m.poolBusy = true
	targets := m.targets()
	video := cfg("zapret.reserveVideo", "jNQXAC9IVRw")
	m.tk.Unlock()
	defer func() {
		m.tk.Lock()
		m.poolBusy = false
		m.tk.Unlock()
	}()

	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return RecoveryApplicationSearchResult{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return RecoveryApplicationSearchResult{}, err
	}
	trial := runIsolatedReserveJob(map[string]any{
		"args": strings.Fields(candidate.Args), "parent": parent, "exe": exe, "video": video, "application": req.Target,
	}, 2*time.Minute)
	result := RecoveryApplicationSearchResult{Strategy: draftHash(candidate.Args), Direct: trial.Direct, Candidate: trial.Candidate,
		Outcome: "inconclusive", Detail: trial.Detail}
	if trial.Measured {
		result.Outcome = "no-improvement"
	}
	if !trial.Passed || !trial.Measured {
		return result, nil
	}
	result.Outcome = "qualified"
	if !req.AllowLive || ctx.Err() != nil || !req.stillNeeded() || !zapretApplicationAutoEnabled() {
		return result, nil
	}
	// The protocol-specific pass is necessary, then the general service and
	// endurance checks guard other applications before changing the live profile.
	regression := isolatedProbe(candidate.Args, targets, video, false, original.Args)
	if !regression.Measured || !regression.Passed {
		result.Detail += " · Контрольные сервисы или длительная проверка не подтвердили замену"
		return result, nil
	}
	if ctx.Err() != nil || !m.commitApplicationProfile(ctx, req, original, candidate, network) {
		result.Detail += " · Рабочий профиль не изменён"
		return result, nil
	}
	result.Outcome = "applied"
	result.Detail += " · Профиль проверен на шлюзе"
	return result, nil
}

func zapretApplicationAutoEnabled() bool {
	return cfgBool("zapret.enabled", true) && cfgBool("zapret.reservePool", false) &&
		cfg("zapret.recoveryMode", "any") == "any" && cfg("zapret.strategy", "") == "" && cfgBool("net.pinFlows", false)
}

func (m *zapret2) commitApplicationProfile(ctx context.Context, req RecoveryApplicationSearchRequest, original, candidate zStrategy, network string) bool {
	if !applyMu.TryLock() {
		return false
	}
	defer applyMu.Unlock()
	return routeOperation("смена прикладного профиля zapret2", false, false, func() error {
		if !m.commitApplicationProfileLocked(ctx, req, original, candidate, network) {
			return errors.New("проверка профиля не завершилась")
		}
		return nil
	}) == nil
}

func (m *zapret2) commitApplicationProfileLocked(ctx context.Context, req RecoveryApplicationSearchRequest, original, candidate zStrategy, network string) bool {
	m.tk.Lock()
	defer m.tk.Unlock()
	current := m.index(m.running)
	if current < 0 || m.strat[current].Args != original.Args || m.poolKey("") != network ||
		m.stopping.Load() || !zapretApplicationAutoEnabled() || !req.stillNeeded() ||
		requireNoNetplanChange() != nil || requireNoRelease() != nil ||
		!allow("zapret.pick", cfgInt("zapret.recoveryLimit", 3), time.Hour) {
		return false
	}
	target := zapretRecoveryTarget(req.Target)
	i := slices.IndexFunc(m.strat, func(s zStrategy) bool { return s.Args == candidate.Args })
	added := i < 0
	if added {
		candidate.Name = "App " + draftHash(candidate.Args)[:16]
		i = len(m.strat)
		m.strat = append(m.strat, candidate)
	}
	rollback := func() bool {
		if !m.apply(current) {
			m.setSt(2, false, "Не восстановлено", "Исходный профиль zapret2 не запустился")
			applySoonWithHistory("ошибка восстановления zapret2", true)
		}
		if added {
			m.strat = m.strat[:i]
			if err := saveJSON("zapret2.json", m.strat); err != nil {
				Log("ERROR", "zapret2: %v", err)
			}
		}
		return false
	}
	if !m.apply(i) {
		return rollback()
	}
	general := m.check()
	if general.setupError != "" || general.total == 0 || general.passed != general.total ||
		!m.probeRecoveryApplicationLocked(ctx, target, wanIface()) ||
		currentZapretPathProof(target, wanIface(), time.Now()).Cause != "responding" ||
		!zapretApplicationAutoEnabled() {
		return rollback()
	}
	if err := saveJSON("zapret2.json", m.strat); err != nil {
		return rollback()
	}
	if err := setCfg("zapret.picked", m.strat[i].Name); err != nil {
		return rollback()
	}
	m.checkedAt = time.Now()
	m.recordHealth(general, "Прикладная стратегия проверена")
	applySoonWithHistory("подтверждена прикладная стратегия zapret2", false)
	return true
}
