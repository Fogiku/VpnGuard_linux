package main

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"
)

const applicationSearchFile = "recovery-application-search.json"

type RecoveryApplicationSearchRequest struct {
	Target      RecoveryProbeTarget
	Diagnosis   string
	Context     string
	AllowLive   bool
	stillNeeded func() bool
}

type RecoveryApplicationSearchResult struct {
	Strategy  string   `json:"strategy,omitempty"`
	Outcome   string   `json:"outcome"`
	Direct    []string `json:"direct,omitempty"`
	Candidate []string `json:"candidate,omitempty"`
	Detail    string   `json:"detail"`
}

type RecoveryApplicationSearchAdapter interface {
	SearchRecoveryApplication(context.Context, RecoveryApplicationSearchRequest) (RecoveryApplicationSearchResult, error)
}

type applicationStrategyResult struct {
	Attempts int   `json:"attempts"`
	Passed   int   `json:"passed"`
	At       int64 `json:"at"`
}

type applicationSearchRecord struct {
	RecoveryApplicationSearchResult
	Provider  string                               `json:"provider"`
	Transport string                               `json:"transport"`
	Diagnosis string                               `json:"diagnosis"`
	At        int64                                `json:"at"`
	Trials    map[string]applicationStrategyResult `json:"trials,omitempty"`
}

type applicationSearchJob struct {
	key, provider, observation string
	req                        RecoveryApplicationSearchRequest
}

var applicationSearch struct {
	sync.Mutex
	history map[string]applicationSearchRecord
	inUse   map[string]bool
	queue   chan applicationSearchJob
}

func startRecoveryApplicationSearch(ctx context.Context) {
	if Sim {
		return
	}
	applicationSearch.Lock()
	applicationSearch.queue = make(chan applicationSearchJob, 8)
	applicationSearch.inUse = make(map[string]bool)
	if !loadJSON(applicationSearchFile, &applicationSearch.history) || len(applicationSearch.history) > 192 {
		applicationSearch.history = nil
	}
	if applicationSearch.history == nil {
		applicationSearch.history = make(map[string]applicationSearchRecord)
	}
	queue := applicationSearch.queue
	applicationSearch.Unlock()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case job := <-queue:
				result := executeApplicationSearch(ctx, job)
				applicationSearch.Lock()
				if len(applicationSearch.history) >= 192 {
					oldest := ""
					for key, existing := range applicationSearch.history {
						if oldest == "" || existing.At < applicationSearch.history[oldest].At {
							oldest = key
						}
					}
					delete(applicationSearch.history, oldest)
				}
				applicationSearch.history[job.key] = recordApplicationSearch(applicationSearch.history[job.key], job, result, time.Now().Unix())
				if err := saveJSON(applicationSearchFile, applicationSearch.history); err != nil {
					Log("WARN", "Прикладной поиск: %v", err)
				}
				delete(applicationSearch.inUse, job.key)
				applicationSearch.Unlock()
			}
		}
	}()
}

func recoveryApplicationSearchView() map[string]applicationSearchRecord {
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	return maps.Clone(applicationSearch.history)
}

// Use only endpoints already scheduled by an enabled routing policy.
func resolveApplicationSearchPlan(key string) (applicationProbePlan, bool) {
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	resources, err := currentRouteResources()
	if err != nil {
		return applicationProbePlan{}, false
	}
	byOwner := make(map[string]routeResource, len(resources))
	for _, resource := range resources {
		byOwner[resource.Owner] = resource
	}
	now := time.Now()
	var dns map[applicationDNSKey]applicationDNSProof
	if routingDNS != nil {
		dns = routingDNS.applicationDNS(now)
	}
	for _, plan := range liveApplicationPlans(model, dns, liveApplicationSignals(now), byOwner) {
		if applicationTargetKey(plan.name, plan.primary, plan.reserve, plan.target) == key {
			return plan, true
		}
	}
	return applicationProbePlan{}, false
}

func currentSearchObservation(key string, target RecoveryProbeTarget) (applicationObservation, bool) {
	row := applicationEvidenceView()[key]
	now := time.Now()
	if !row.Active || !recoveryDiagnosisTTL(row, now) || row.Endpoint != target.Address.String() || row.Host != target.Host ||
		row.PrimaryProof == nil || row.ReserveProof == nil ||
		row.PrimaryProof.ExpiresAt <= now.Unix() || row.ReserveProof.ExpiresAt <= now.Unix() {
		return row, false
	}
	return row, true
}

func enqueueApplicationSearch(provider string, plan applicationProbePlan, row applicationObservation, auto bool) (string, error) {
	p := findEgress(provider)
	if p == nil || p.Exit() == nil || p.Exit().Block {
		return "", errors.New("неизвестный интернет-выход")
	}
	if _, ok := recoveryImplementation(p).(RecoveryApplicationSearchAdapter); auto && !ok {
		return "", errors.New("выход не поддерживает автоматический прикладной поиск")
	}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	if model.Global.strictGeo() || plan.target.policy.Country != "" || model.Policy[provider].Disabled {
		return "", errors.New("действующая политика запрещает испытание через этот выход")
	}
	target := recoveryTarget(plan.target)
	if target.Address.Port() != 443 || target.Transport != "https" && target.Transport != "quic" ||
		row.Diagnosis == "ip-path-suspected" || !row.Active || !recoveryDiagnosisTTL(row, time.Now()) {
		return "", errors.New("нет свежего подтверждения проблемы HTTPS или QUIC для испытания")
	}
	if auto && provider != plan.primary {
		return "", errors.New("автозамена разрешена только для основного выхода политики")
	}
	observation := applicationTargetKey(plan.name, plan.primary, plan.reserve, plan.target)
	key := draftHash(provider + "\x00" + row.Revision + "\x00" + row.Diagnosis + "\x00" + wanIface())
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	if applicationSearch.queue == nil {
		return "", errors.New("испытательный планировщик недоступен")
	}
	if applicationSearch.inUse[key] {
		return key, nil
	}
	if auto && time.Now().Unix()-applicationSearch.history[key].At < int64((15*time.Minute)/time.Second) {
		return key, nil
	}
	job := applicationSearchJob{key, provider, observation, RecoveryApplicationSearchRequest{
		Target: target, Diagnosis: row.Diagnosis, Context: key, AllowLive: auto,
		stillNeeded: func() bool {
			saved, ok := currentSearchObservation(observation, target)
			if !ok || saved.Revision != row.Revision || saved.Diagnosis == "ip-path-suspected" {
				return false
			}
			current, ok := resolveApplicationSearchPlan(observation)
			rtMu.Lock()
			allowed := !rt.Global.strictGeo() && !rt.Policy[provider].Disabled
			rtMu.Unlock()
			return ok && allowed && current.primary == provider && current.target.policy.Country == ""
		},
	}}
	select {
	case applicationSearch.queue <- job:
		applicationSearch.inUse[key] = true
		return key, nil
	default:
		return "", errors.New("очередь испытаний заполнена")
	}
}

func queueAutomaticRecoverySearch(plan applicationProbePlan, row applicationObservation) {
	if cfgBool("zapret.reservePool", false) {
		_, _ = enqueueApplicationSearch(plan.primary, plan, row, true)
	}
}

func executeApplicationSearch(ctx context.Context, job applicationSearchJob) RecoveryApplicationSearchResult {
	if ctx.Err() != nil || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: "Сетевые изменения или остановка агента"}
	}
	plan, planOK := resolveApplicationSearchPlan(job.observation)
	_, proofOK := currentSearchObservation(job.observation, job.req.Target)
	rtMu.Lock()
	allowed := !rt.Global.strictGeo() && !rt.Policy[job.provider].Disabled
	rtMu.Unlock()
	if !planOK || !proofOK || !allowed || plan.target.policy.Country != "" {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: "Прикладное наблюдение или политика изменились"}
	}
	budget := currentResourceBudget()
	finish, ok := beginOptionalWork(budget.HTTPSDiagnostics, budget)
	if !ok {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: "Лимит диагностической нагрузки"}
	}
	defer finish()
	p := findEgress(job.provider)
	adapter, ok := recoveryImplementation(p).(RecoveryApplicationSearchAdapter)
	var result RecoveryApplicationSearchResult
	var err error
	if ok {
		result, err = adapter.SearchRecoveryApplication(ctx, job.req)
	} else {
		result, err = measureRecoveryTunnelApplication(ctx, job.provider, plan.target)
	}
	if err != nil {
		result.Outcome, result.Detail = "deferred", err.Error()
	}
	return result
}

func recordApplicationSearch(old applicationSearchRecord, job applicationSearchJob, result RecoveryApplicationSearchResult, now int64) applicationSearchRecord {
	trials := maps.Clone(old.Trials)
	if result.Strategy != "" && result.Outcome != "deferred" && result.Outcome != "inconclusive" {
		if trials == nil {
			trials = make(map[string]applicationStrategyResult)
		}
		if _, found := trials[result.Strategy]; !found && len(trials) >= 24 {
			oldest := ""
			for k, trial := range trials {
				if oldest == "" || trial.At < trials[oldest].At {
					oldest = k
				}
			}
			delete(trials, oldest)
		}
		entry := trials[result.Strategy]
		if entry.Attempts >= 256 {
			entry.Attempts /= 2
			entry.Passed /= 2
		}
		entry.Attempts++
		if result.Outcome == "qualified" || result.Outcome == "applied" {
			entry.Passed++
		}
		entry.At = now
		trials[result.Strategy] = entry
	}
	return applicationSearchRecord{result, job.provider, job.req.Target.Transport, job.req.Diagnosis, now, trials}
}
