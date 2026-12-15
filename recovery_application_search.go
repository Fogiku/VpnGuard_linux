package main

import (
	"context"
	"errors"
	"maps"
	"strings"
	"sync"
	"time"
)

const applicationSearchFile = "recovery-application-search.json"

type RecoveryApplicationSearchRequest struct {
	Target         RecoveryProbeTarget
	Diagnosis      string
	Context        string
	FamilyContext  string
	AllowLive      bool
	stillNeeded    func() bool
	scopeAllowed   func() bool
	sessionCurrent func() bool
}

type RecoveryApplicationSearchResult struct {
	Family           string                    `json:"family,omitempty"`
	Strategy         string                    `json:"strategy,omitempty"`
	Outcome          string                    `json:"outcome"`
	Direct           []string                  `json:"direct,omitempty"`
	Candidate        []string                  `json:"candidate,omitempty"`
	Detail           string                    `json:"detail"`
	Comparable       bool                      `json:"comparable,omitempty"`
	DirectPassed     int                       `json:"directPassed"`
	CandidatePassed  int                       `json:"candidatePassed"`
	DirectQuality    *applicationSearchQuality `json:"directQuality,omitempty"`
	CandidateQuality *applicationSearchQuality `json:"candidateQuality,omitempty"`
	Deployment       *applicationDeployment    `json:"deployment,omitempty"`
	pathProof        *RecoveryProof
}

type applicationDeployment struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

type RecoveryApplicationSearchAdapter interface {
	SearchRecoveryApplication(context.Context, RecoveryApplicationSearchRequest) (RecoveryApplicationSearchResult, error)
}

type applicationStrategyResult struct {
	Attempts int                       `json:"attempts"`
	Passed   int                       `json:"passed"`
	Failed   int                       `json:"failed,omitempty"`
	At       int64                     `json:"at"`
	Quality  *applicationSearchQuality `json:"quality,omitempty"`
}

type applicationSearchRecord struct {
	RecoveryApplicationSearchResult
	Provider      string                               `json:"provider"`
	FamilyContext string                               `json:"familyContext,omitempty"`
	Transport     string                               `json:"transport"`
	Diagnosis     string                               `json:"diagnosis"`
	At            int64                                `json:"at"`
	Trials        map[string]applicationStrategyResult `json:"trials,omitempty"`
}

type applicationSearchJob struct {
	key, provider, observation string
	req                        RecoveryApplicationSearchRequest
	queuedAt                   time.Time
	priority                   int
	generation                 uint64
	automatic                  bool
}

var applicationSearch struct {
	sync.Mutex
	history         map[string]applicationSearchRecord
	inUse           map[string]bool
	pending         []applicationSearchJob
	wake            chan struct{}
	optimizer       recoveryOptimizerState
	running         string
	cancelAutomatic context.CancelFunc
}

func startRecoveryApplicationSearch(ctx context.Context) {
	applicationSearch.Lock()
	if !loadJSON(recoveryOptimizerFile, &applicationSearch.optimizer) {
		applicationSearch.optimizer = recoveryOptimizerState{}
	}
	if Sim {
		applicationSearch.Unlock()
		return
	}
	applicationSearch.pending = nil
	applicationSearch.wake = make(chan struct{}, 1)
	applicationSearch.inUse = make(map[string]bool)
	if !loadJSON(applicationSearchFile, &applicationSearch.history) || len(applicationSearch.history) > 192 {
		applicationSearch.history = nil
	}
	if applicationSearch.history == nil {
		applicationSearch.history = make(map[string]applicationSearchRecord)
	}
	wake := applicationSearch.wake
	applicationSearch.Unlock()
	workers.Go(func() { scheduleRecoveryApplicationSearch(ctx) })
	workers.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			}
			for ctx.Err() == nil {
				applicationSearch.Lock()
				if len(applicationSearch.pending) == 0 {
					applicationSearch.Unlock()
					break
				}
				index := recoverySearchNext(applicationSearch.pending, time.Now())
				job := applicationSearch.pending[index]
				jobCtx, cancel := context.WithCancel(ctx)
				if job.automatic {
					applicationSearch.cancelAutomatic = cancel
				}
				applicationSearch.running = job.provider
				applicationSearch.pending = append(applicationSearch.pending[:index], applicationSearch.pending[index+1:]...)
				applicationSearch.Unlock()
				result := executeApplicationSearch(jobCtx, job)
				cancelled := jobCtx.Err() != nil
				if cancelled && result.Outcome == "qualified" {
					if result.Deployment == nil {
						result.Deployment = &applicationDeployment{"cancelled", "Сессия изменена после испытания"}
					}
					cancelled = false
				}
				cancel()
				finishApplicationSearch(job, result, cancelled)
				if !cancelled && job.automatic && !job.req.AllowLive && result.Outcome == "qualified" {
					recordQualifiedReserve(job, result)
				}
			}
		}
	})
}

func recoverySearchNext(jobs []applicationSearchJob, now time.Time) int {
	best, highest := 0, -1
	for i, job := range jobs {
		score := job.priority + max(0, int(now.Sub(job.queuedAt)/(15*time.Second)))
		if score > highest {
			best, highest = i, score
		}
	}
	return best
}

func finishApplicationSearch(job applicationSearchJob, result RecoveryApplicationSearchResult, cancelled bool) {
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	applicationSearch.running = ""
	applicationSearch.cancelAutomatic = nil
	delete(applicationSearch.inUse, job.key)
	if cancelled {
		return
	}
	if _, exists := applicationSearch.history[job.key]; !exists && len(applicationSearch.history) >= 192 {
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
	applicationSearch.optimizer.Completed++
	if applicationSearch.optimizer.Mode != "" {
		if err := saveJSON(recoveryOptimizerFile, applicationSearch.optimizer); err != nil {
			Log("WARN", "Сессия оптимизатора: %v", err)
		}
	}
}

func recoveryApplicationSearchView() map[string]applicationSearchRecord {
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	return maps.Clone(applicationSearch.history)
}

// Use only endpoints already scheduled by an enabled routing policy.
func resolveApplicationSearchPlan(key string) (applicationProbePlan, bool) {
	for _, plan := range currentApplicationSearchPlans() {
		if applicationTargetKey(plan.name, plan.primary, plan.reserve, plan.target) == key {
			return plan, true
		}
	}
	return applicationProbePlan{}, false
}

func currentApplicationSearchPlans() []applicationProbePlan {
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	resources, err := currentRouteResources()
	if err != nil {
		return nil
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
	return liveApplicationPlans(model, dns, liveApplicationSignals(now), byOwner)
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
	if provider == "zapret" && !strategyEnabled() {
		return "", errStrategyModule
	}
	p := findEgress(provider)
	if p == nil || p.Exit() == nil || p.Exit().Block {
		return "", errors.New("неизвестный интернет-выход")
	}
	if auto && provider == "direct" && row.Diagnosis != "ip-path-suspected" {
		return "", errors.New("прямой выход используется для проверки гипотезы IP-фильтрации")
	}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	if model.Global.StrictGeo() || plan.target.policy.Country != "" || model.Policy[provider].Disabled {
		return "", errors.New("действующая политика запрещает испытание через этот выход")
	}
	target := recoveryTarget(plan.target)
	if !row.Active || !recoveryDiagnosisTTL(row, time.Now()) || !target.Address.IsValid() {
		return "", errors.New("нет свежего подтверждения проблемы с приложением")
	}
	if p.Exit().Queue && !zapretScopedHostAllowed(target.Host) {
		return "", errors.New("домен исключён из обработки zapret2")
	}
	if p.Exit().Queue && row.Diagnosis != "ip-path-suspected" &&
		(target.Address.Port() != 443 || target.Transport != "https" && target.Transport != "quic") {
		return "", errors.New("для zapret2 доступны профили TLS и QUIC на порту 443")
	}
	if auto && provider != plan.primary && (provider != plan.reserve || p.Exit().Queue || p.ID() == "direct") {
		return "", errors.New("испытательный выход должен входить в прикладную политику")
	}
	observation := applicationTargetKey(plan.name, plan.primary, plan.reserve, plan.target)
	network := wanIface() + "\x00" + cfg("zapret.componentNetwork", "")
	familyContext := draftHash(provider + "\x00" + target.Host + "\x00" + target.Transport + "\x00" + row.Diagnosis + "\x00" + network)
	contextParts := []string{provider, row.Revision, row.Diagnosis, network}
	if provider != plan.primary {
		contextParts = append(contextParts, observation)
	}
	key := draftHash(strings.Join(contextParts, "\x00"))
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	generation := applicationSearch.optimizer.Generation
	if auto && applicationSearch.optimizer.Mode != "" && applicationSearch.optimizer.Mode != "running" {
		return "", errors.New("автоматический поиск приостановлен")
	}
	if applicationSearch.wake == nil {
		return "", errors.New("испытательный планировщик недоступен")
	}
	if applicationSearch.inUse[key] {
		return key, nil
	}
	now := time.Now()
	previous := applicationSearch.history[key]
	retryDelay := applicationSearchRetry(provider, previous)
	if auto && now.Sub(time.Unix(previous.At, 0)) < retryDelay {
		return key, nil
	}
	if len(applicationSearch.pending) >= 8 {
		return "", errors.New("очередь испытаний заполнена")
	}
	scopeAllowed := func() bool {
		current, ok := resolveApplicationSearchPlan(observation)
		rtMu.Lock()
		allowed := !rt.Global.StrictGeo() && !rt.Policy[provider].Disabled
		rtMu.Unlock()
		return ok && allowed && current.primary == provider && current.target.policy.Country == "" &&
			recoveryTarget(current.target) == target && (provider != "zapret" || zapretScopedHostAllowed(target.Host))
	}
	req := RecoveryApplicationSearchRequest{Target: target, Diagnosis: row.Diagnosis, Context: key, FamilyContext: familyContext, AllowLive: auto && provider == plan.primary,
		scopeAllowed: scopeAllowed, sessionCurrent: func() bool { return currentOptimizerGeneration(generation) }, stillNeeded: func() bool {
			saved, ok := currentSearchObservation(observation, target)
			return currentOptimizerGeneration(generation) && ok && saved.Revision == row.Revision && saved.Diagnosis != "ip-path-suspected" && scopeAllowed()
		}}
	priority := 0
	if !auto {
		priority = 4
	}
	if row.Diagnosis == "ip-path-suspected" || plan.priority {
		priority += 2
	}
	applicationSearch.pending = append(applicationSearch.pending, applicationSearchJob{key, provider, observation, req, now, priority, generation, auto})
	applicationSearch.inUse[key] = true
	select {
	case applicationSearch.wake <- struct{}{}:
	default:
	}
	return key, nil
}

func queueAutomaticRecoverySearch(plan applicationProbePlan, row applicationObservation) {
	enabled := cfgBool("zapret.reservePool", false)
	if plan.primary != "zapret" {
		enabled = cfgBool("net.selfHealEgress", false)
	}
	if enabled || optimizerView().Mode == "running" {
		queueRecoveryPlan(plan, row)
	}
}

func queueRecoveryPlan(plan applicationProbePlan, row applicationObservation) {
	if row.Diagnosis == "ip-path-suspected" || plan.primary == "zapret" || plan.target.policy.network() != "udp" {
		_, _ = enqueueApplicationSearch(plan.primary, plan, row, true)
	}
	if row.Control == "responding" && row.Diagnosis != "ip-path-suspected" {
		_, _ = enqueueApplicationSearch(plan.reserve, plan, row, true)
	}
}

func applicationSearchRetry(provider string, previous applicationSearchRecord) time.Duration {
	if previous.Deployment != nil {
		switch previous.Deployment.State {
		case "deferred":
			return 45 * time.Second
		case "rejected", "capacity", "disabled":
			return 20 * time.Second
		}
	}
	if previous.Outcome == "topology-changed" {
		return 45 * time.Second
	}
	switch previous.Outcome {
	case "deferred":
		return 30 * time.Second
	case "exhausted":
		return time.Hour
	case "qualified", "applied", "direct-responding":
		return 10 * time.Minute
	case "no-improvement", "matrix-failed":
		if provider == "zapret" {
			return 15 * time.Second
		}
	}
	return 2 * time.Minute
}

func scheduleRecoveryApplicationSearch(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if mode := optimizerView().Mode; mode != "running" && (mode != "auto" || !cfgBool("zapret.reservePool", false) && !cfgBool("net.selfHealEgress", false)) {
				continue
			}
			rows := applicationEvidenceView()
			for _, plan := range currentApplicationSearchPlans() {
				row := rows[applicationTargetKey(plan.name, plan.primary, plan.reserve, plan.target)]
				if row.Active && row.StableProbes >= 3 && row.At-row.StableSince >= 30 && recoveryDiagnosisTTL(row, now) {
					queueAutomaticRecoverySearch(plan, row)
				}
			}
		}
	}
}

func executeApplicationSearch(ctx context.Context, job applicationSearchJob) (result RecoveryApplicationSearchResult) {
	if job.provider == "zapret" && !strategyEnabled() {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: errStrategyModule.Error()}
	}
	revision := routeCounterRevision.Load()
	if ctx.Err() != nil || job.automatic && !currentOptimizerGeneration(job.generation) || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: "Сетевые изменения или остановка агента"}
	}
	plan, planOK := resolveApplicationSearchPlan(job.observation)
	observation, proofOK := currentSearchObservation(job.observation, job.req.Target)
	rtMu.Lock()
	allowed := !rt.Global.StrictGeo() && !rt.Policy[job.provider].Disabled
	rtMu.Unlock()
	if !planOK || !proofOK || !allowed || plan.target.policy.Country != "" ||
		job.automatic && job.provider != plan.primary && job.provider != plan.reserve {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: "Прикладное наблюдение или политика изменились"}
	}
	finish, admissionErr := recoveries.begin(ctx, job.provider)
	if admissionErr != nil {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: admissionErr.Error()}
	}
	defer finish()
	defer func() {
		if result.Outcome == "applied" || result.Outcome == "topology-changed" {
			return
		}
		if err := checkObservation(ctx, revision); err != nil {
			result = RecoveryApplicationSearchResult{Outcome: "deferred", Detail: err.Error()}
		}
	}()
	if observation.Diagnosis == "ip-path-suspected" && job.provider == plan.primary {
		return verifyRecoveryIPHypothesis(ctx, plan, observation)
	}
	p := findEgress(job.provider)
	if p == nil || !p.Ready() {
		return RecoveryApplicationSearchResult{Outcome: "deferred", Detail: "Выход сменился или остановлен"}
	}
	adapter, ok := recoveryImplementation(p).(RecoveryApplicationSearchAdapter)
	var err error
	if ok {
		result, err = adapter.SearchRecoveryApplication(ctx, job.req)
	} else {
		result, err = measureRecoveryTunnelApplication(ctx, job.provider, plan.target)
	}
	if err != nil {
		if result.Outcome == "" || result.Outcome == "inconclusive" {
			result.Outcome, result.Detail = "deferred", err.Error()
		}
	}
	return result
}

func recordApplicationSearch(old applicationSearchRecord, job applicationSearchJob, result RecoveryApplicationSearchResult, now int64) applicationSearchRecord {
	trials := maps.Clone(old.Trials)
	measured := result.Outcome == "qualified" || result.Outcome == "applied" ||
		result.Outcome == "no-improvement" || result.Outcome == "matrix-failed" || result.Outcome == "topology-changed"
	family := result.Family
	if family == "" {
		family = result.Strategy
	}
	if family != "" && measured {
		if trials == nil {
			trials = make(map[string]applicationStrategyResult)
		}
		if _, found := trials[family]; !found && len(trials) >= 24 {
			oldest := ""
			for k, trial := range trials {
				if oldest == "" || trial.At < trials[oldest].At {
					oldest = k
				}
			}
			delete(trials, oldest)
		}
		entry := trials[family]
		if entry.Attempts >= 256 {
			entry.Attempts /= 2
			entry.Passed /= 2
			entry.Failed /= 2
		}
		entry.Attempts++
		if result.Outcome == "qualified" || result.Outcome == "applied" || result.Outcome == "topology-changed" {
			entry.Passed++
		} else {
			entry.Failed++
		}
		entry.At = now
		if result.CandidateQuality != nil && result.CandidateQuality.Passed >= 2 {
			entry.Quality = result.CandidateQuality
		}
		trials[family] = entry
	}
	return applicationSearchRecord{RecoveryApplicationSearchResult: result, Provider: job.provider, FamilyContext: job.req.FamilyContext,
		Transport: job.req.Target.Transport, Diagnosis: job.req.Diagnosis, At: now, Trials: trials}
}

func zapretScopedHostAllowed(host string) bool {
	for _, exclude := range strings.FieldsFunc(cfg("zapret.exclude", ""), func(c rune) bool {
		return c == ',' || c == ';' || c == '\n' || c == '\r' || c == ' ' || c == '\t'
	}) {
		exclude = strings.TrimPrefix(dnsName(exclude), "*.")
		if host == exclude || strings.HasSuffix(host, "."+exclude) {
			return false
		}
	}
	return true
}
