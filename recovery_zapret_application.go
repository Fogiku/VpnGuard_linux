package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"
)

func (m *zapret2) SearchRecoveryApplication(ctx context.Context, req RecoveryApplicationSearchRequest) (RecoveryApplicationSearchResult, error) {
	if Sim || !cfgBool("zapret.enabled", true) || !m.tk.TryLock() {
		return RecoveryApplicationSearchResult{}, errors.New("zapret2 недоступен или занят")
	}
	current := m.index(m.running)
	if current < 0 || m.poolBusy || m.poolSetupBusy || m.compareBusy || m.stopping.Load() || m.nfqDiagnosticPressure(time.Now()) {
		m.tk.Unlock()
		return RecoveryApplicationSearchResult{}, errors.New("испытательный ресурс zapret2 занят")
	}
	original := m.strat[current]
	network, deployed := m.poolKey(""), m.installedArgs
	activeProfiles := slices.Clone(m.appProfiles)
	activeArgs := original.Args
	for _, p := range activeProfiles {
		if sameZapretApplicationScope(p.Target, req.Target) {
			activeArgs = p.args
			break
		}
	}
	history := recoveryApplicationSearchView()
	previous := history[req.Context]
	candidate, ok := selectApplicationCandidate(req, m.strat, previous, time.Now().Unix(), activeArgs, recoveryFamilyExperience(history, req.FamilyContext, req.Context, time.Now()))
	if !ok {
		m.tk.Unlock()
		return RecoveryApplicationSearchResult{Outcome: "exhausted", Detail: "Совместимые варианты уже проверены в этом контексте"}, nil
	}
	tokens, _ := scopedZapretTokens(req.Target, candidate.Args)
	profile := zapretApplicationProfile{Target: req.Target, Revision: draftHash(tokens), args: candidate.Args, allowed: req.scopeAllowed}
	// The measurement always uses the same scoped dispatcher the gateway
	// will run. A full table may still be measured without committing.
	proposed := withZapretApplicationProfile(activeProfiles, profile)
	if len(proposed) > 0 {
		if _, err := composeZapretApplicationProfiles(original.Args, proposed); err != nil {
			proposed = nil
		}
	}
	matrix := proposed
	if len(matrix) == 0 {
		matrix = []zapretApplicationProfile{profile}
	}
	args, err := composeZapretApplicationProfiles(original.Args, matrix)
	if err != nil {
		m.tk.Unlock()
		return RecoveryApplicationSearchResult{}, err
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
	job := map[string]any{"args": strings.Fields(args), "parent": parent, "exe": exe, "video": video}
	job["application"] = req.Target
	trial := runIsolatedReserveJobContext(ctx, job, 2*time.Minute)
	result := RecoveryApplicationSearchResult{Strategy: profile.Revision, Family: zapretMechanism(tokens), Direct: trial.Direct, Candidate: trial.Candidate,
		Outcome: "inconclusive", Detail: trial.Detail,
		DirectQuality:    summarizeApplicationSamples(trial.DirectSamples, time.Duration(trial.ElapsedMS)*time.Millisecond),
		CandidateQuality: summarizeApplicationSamples(trial.CandidateSamples, time.Duration(trial.ElapsedMS)*time.Millisecond)}
	if trial.Measured && len(trial.Candidate) > 0 {
		result.Outcome = "no-improvement"
	} else if len(trial.Direct) == 1 && trial.Direct[0] == "responding" {
		result.Outcome = "direct-responding"
	}
	if len(trial.Direct) == 2 && len(trial.Candidate) == 3 {
		result.DirectPassed, result.CandidatePassed = countReachable(trial.Direct), countReachable(trial.Candidate)
		result.Comparable = true
	}
	if !trial.Passed || !trial.Measured {
		return result, nil
	}
	result.Outcome = "qualified"
	if len(proposed) > 1 {
		delete(job, "application")
		job["applications"] = appProfileTargets(proposed)
		stability := runIsolatedReserveJobContext(ctx, job, 3*time.Minute)
		if !stability.Measured || !stability.Passed {
			result.Outcome = "matrix-failed"
			result.Detail += " · " + stability.Detail
			return result, nil
		}
		result.Detail += " · " + stability.Detail
	}
	if len(proposed) == 0 || !req.AllowLive || ctx.Err() != nil || !req.stillNeeded() || !zapretApplicationAutoEnabled() {
		return result, nil
	}
	// Confirm general services and sustained transfer with the combined
	// configuration before opening a short live verification window.
	regression := isolatedJobContext(ctx, args, targets, video, false, original.Args, "", false, "")
	if !regression.Measured || !regression.Passed {
		result.Detail += " · Контрольные сервисы или длительная проверка не подтвердили замену"
		return result, nil
	}
	if ctx.Err() != nil || !m.commitApplicationProfile(ctx, req, original, activeProfiles, proposed, network, deployed) {
		result.Outcome = "topology-changed"
		result.Detail += " · Для установки требуется свежая проверка профилей и маршрута"
		return result, nil
	}
	result.Outcome = "applied"
	result.Detail += " · Прикладной профиль проверен на шлюзе"
	return result, nil
}

func countReachable(outcomes []string) int {
	count := 0
	for _, outcome := range outcomes {
		if outcome == "responding" {
			count++
		}
	}
	return count
}

func zapretApplicationAutoEnabled() bool {
	return cfgBool("zapret.enabled", true) && cfgBool("zapret.reservePool", false) &&
		cfg("zapret.recoveryMode", "any") == "any" && cfg("zapret.strategy", "") == "" && cfgBool("net.pinFlows", false)
}

func (m *zapret2) commitApplicationProfile(ctx context.Context, req RecoveryApplicationSearchRequest, original zStrategy, baseline, proposed []zapretApplicationProfile, network, deployed string) bool {
	if !applyMu.TryLock() {
		return false
	}
	defer applyMu.Unlock()
	return routeOperation("смена прикладных профилей zapret2", false, false, func() error {
		m.tk.Lock()
		defer m.tk.Unlock()
		if !m.commitApplicationProfileLocked(ctx, req, original, baseline, proposed, network, deployed) {
			return errors.New("проверка профилей не завершилась")
		}
		return nil
	}) == nil
}

func (m *zapret2) commitApplicationProfileLocked(ctx context.Context, req RecoveryApplicationSearchRequest, original zStrategy, baseline, proposed []zapretApplicationProfile, network, deployed string) bool {
	current := m.index(m.running)
	if current < 0 || time.Since(m.lastScopedReload) < 2*time.Minute || m.nfqDiagnosticPressure(time.Now()) ||
		m.strat[current].Args != original.Args || m.poolKey("") != network ||
		m.stopping.Load() || !zapretApplicationAutoEnabled() || !req.stillNeeded() ||
		requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return false
	}
	now := time.Now()
	if m.installedArgs != deployed {
		var ok bool
		proposed, ok = rebaseAfterScopedRetirement(baseline, m.appProfiles, proposed, now)
		expected, err := composeZapretApplicationProfiles(original.Args, m.appProfiles)
		if !ok || err != nil || expected != m.installedArgs {
			return false
		}
	}
	for i := range proposed {
		if !proposed[i].allowed() || (!proposed[i].Expires.IsZero() && !proposed[i].Expires.After(now)) {
			return false
		}
		if proposed[i].Expires.IsZero() {
			proposed[i].Expires = now.Add(30 * time.Minute)
		}
	}
	if !allow("zapret.pick", cfgInt("zapret.recoveryLimit", 3), time.Hour) {
		return false
	}
	previous := m.appProfiles
	if !m.installScopedProfiles(original, proposed) {
		return false
	}
	rollback := func() bool {
		if !m.installScopedProfiles(original, previous) {
			m.setSt(2, false, "Не восстановлено", "Исходный набор профилей zapret2 не запустился")
			applySoonWithHistory("ошибка восстановления zapret2", true)
		}
		return false
	}
	general := m.check()
	if general.setupError != "" || general.total == 0 || general.passed != general.total || !zapretApplicationAutoEnabled() {
		return rollback()
	}
	for i := range m.appProfiles {
		target := zapretRecoveryTarget(m.appProfiles[i].Target)
		if !m.probeRecoveryApplicationLocked(ctx, target, wanIface()) ||
			currentZapretPathProof(target, wanIface(), time.Now()).Cause != "responding" {
			return rollback()
		}
		m.appProfiles[i].Checked, m.appProfiles[i].Failures = time.Now(), 0
	}
	if !req.sessionCurrent() {
		return rollback()
	}
	m.checkedAt = time.Now()
	m.recordHealth(general, "Прикладные профили проверены")
	applySoonWithHistory("подтверждены прикладные профили zapret2", false)
	return true
}

// Removal of an expired CDN endpoint is safe during an isolated matrix.
// An addition, replacement or unexplained removal requires a new matrix.
func rebaseAfterScopedRetirement(before, live, proposed []zapretApplicationProfile, now time.Time) ([]zapretApplicationProfile, bool) {
	present := func(profiles []zapretApplicationProfile, profile zapretApplicationProfile) bool {
		return slices.ContainsFunc(profiles, func(other zapretApplicationProfile) bool {
			return other.Revision == profile.Revision && sameZapretApplicationScope(other.Target, profile.Target)
		})
	}
	for _, current := range live {
		if !present(before, current) {
			return nil, false
		}
	}
	for _, old := range before {
		if !present(live, old) && old.Expires.After(now) && old.allowed() {
			return nil, false
		}
	}
	return slices.DeleteFunc(slices.Clone(proposed), func(profile zapretApplicationProfile) bool {
		return !profile.Expires.IsZero() && !present(live, profile)
	}), true
}
