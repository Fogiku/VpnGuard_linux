package main

import (
	"fmt"
	"strings"
	"time"
)

func (h searchHistory) newFailure(p searchObservation) bool {
	for i := len(h) - 1; i >= 0; i-- {
		o := h[i]
		if o.Method != p.Method || !o.At.After(p.At) {
			continue
		}
		if o.Verdict != "shared" && o.Verdict != "unknown" && (serviceResult(o, 2) == "fail" || serviceResult(o, 0) == "fail" || serviceResult(o, 1) == "fail") {
			return true
		}
	}
	return false
}
func (l *strategyLab) finishCandidate(z *zapret2, network string, plan screenPlan, method string, cached bool) {
	z.tk.Lock()
	defer z.tk.Unlock()
	z.poolNext = time.Time{}
	state := "Предварительная проверка пройдена"
	if cached {
		state = "Есть свежий результат"
	}
	l.setSt(0, false, state, method+" · допуск в резерв только после двух полных проверок")
}

// A generated draft is checked in its own network before it can be described
// as successful. The startup-only action remains a separate local smoke test.
func checkDraft(d zapretDraft) (string, error) {
	if Sim {
		return trialZapretArgs("ИИ-черновик", d.Args, "http")
	}
	z := mod("zapret").(*zapret2)
	z.tk.Lock()
	if !strategyEnabled() || !cfgBool("zapret.enabled", true) || z.stopping.Load() || z.compareBusy || z.poolSetupBusy || z.poolBusy || z.screenWaiting || requireNoNetplanChange() != nil || requireNoRelease() != nil || !zapretTrialMu.TryLock() {
		z.tk.Unlock()
		return "", errZapretTrialBusy
	}
	z.poolBusy = true
	plan, network := searchPlan(), z.mediaNetwork()
	z.tk.Unlock()
	defer zapretTrialMu.Unlock()
	p := zStrategy{Name: "ИИ " + d.SHA256[:12], Args: d.Args}
	result := runStrategyScreen(workers.Context(), p, plan)
	z.tk.Lock()
	defer z.tk.Unlock()
	z.poolBusy = false
	if !strategyEnabled() || plan != searchPlan() || network != z.mediaNetwork() || z.stopping.Load() {
		return "", fmt.Errorf("условия проверки изменились")
	}
	targets := screenTargets(plan)
	obs := observeSearch(p, "draft", plan, result, targets, "Проверка нового ИИ-черновика", time.Now())
	if err := rememberSearch(network, obs, ""); err != nil {
		return "", err
	}
	report := newScreenReport(p, network, plan, result, targets)
	if !report.good() {
		return "", fmt.Errorf("не пройдены этапы · %s · %s", obs.failures(), report.Detail)
	}
	return report.Detail, nil
}

// A later failure in qualification or the double comparison supersedes a
// preliminary pass. Only reuse the affected component, never grant credit
// for stages measured under a different plan.
func (h searchHistory) recentCandidateFailure(now time.Time) *searchObservation {
	for i := len(h) - 1; i >= 0; i-- {
		o := h[i]
		if now.Sub(o.At) >= 30*time.Minute || o.Verdict == "shared" || o.Verdict == "unknown" {
			continue
		}
		if o.Source != "compare" && o.Source != "reserve" && o.Source != "draft" && o.Source != "joint" {
			continue
		}
		if o.Source == "joint" || o.Verdict == "pass" {
			return nil
		}
		if o.Focus != "discord" && o.Focus != "video" && o.Focus != "player" || strings.Contains(o.Stats, "DNS") || strings.Contains(o.Stats, "отклонил") {
			continue
		}
		if _, ok := readJoint(o.Method); !ok {
			v, d, other, ok := serviceMethods(o.Method)
			if !ok {
				continue
			}
			o.Method = (jointMethods{v, other, d}).profile().Name
			if o.Method == "" {
				continue
			}
		}
		for _, stage := range searchStages {
			if o.Checks[stage] == "fail" {
				o.Checks = map[string]string{stage: "fail"}
				return &o
			}
		}
	}
	return nil
}
