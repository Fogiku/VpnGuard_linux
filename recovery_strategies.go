package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

const recoveryExperienceFile = "recovery-experience.json"

type RecoveryStrategy struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Scope string `json:"scope"`
}

// RecoveryTrialRequest selects a declared strategy. Client is needed for an
// isolated route trial and only refers to an existing WireGuard client.
type RecoveryTrialRequest struct {
	Strategy string
	Client   string
}

type RecoveryTrialResult struct {
	Outcome   string `json:"outcome"`
	Detail    string `json:"detail"`
	ElapsedMS int64  `json:"elapsedMs"`
}

// RecoveryStrategyAdapter associates a provider with its native strategies.
// Trials must keep production policy intact or guard and restore maintenance.
type RecoveryStrategyAdapter interface {
	RecoveryStrategies() []RecoveryStrategy
	TrialRecovery(context.Context, RecoveryTrialRequest) (RecoveryTrialResult, error)
}

type recoveryExperienceRow struct {
	Scope   string `json:"scope"`
	Trials  int    `json:"trials"`
	Passed  int    `json:"passed"`
	Last    int64  `json:"last"`
	LastMS  int64  `json:"lastMs"`
	Outcome string `json:"outcome"`
}

var recoveryExperience struct {
	sync.Mutex
	rows map[string]recoveryExperienceRow
}

func loadRecoveryExperience() {
	var rows map[string]recoveryExperienceRow
	if !loadJSON(recoveryExperienceFile, &rows) || len(rows) > 128 {
		return
	}
	for key, row := range rows {
		if row.Trials < 1 || row.Trials > 256 || row.Passed < 0 || row.Passed > row.Trials || row.LastMS < 0 {
			delete(rows, key)
		}
	}
	recoveryExperience.Lock()
	recoveryExperience.rows = rows
	recoveryExperience.Unlock()
}

func recoveryExperienceKey(id string, strategy RecoveryStrategy) string {
	return id + "/" + strategy.Scope + "/" + strategy.ID
}

func recordRecoveryTrial(key, scope string, result RecoveryTrialResult, now time.Time) {
	if Sim || result.Outcome != "passed" && result.Outcome != "failed" {
		return
	}
	recoveryExperience.Lock()
	defer recoveryExperience.Unlock()
	rows := recoveryExperience.rows
	if rows == nil {
		rows = make(map[string]recoveryExperienceRow)
		recoveryExperience.rows = rows
	}
	row, exists := rows[key]
	if !exists && len(rows) >= 128 {
		oldest := ""
		for other, entry := range rows {
			if oldest == "" || entry.Last < rows[oldest].Last || entry.Last == rows[oldest].Last && other < oldest {
				oldest = other
			}
		}
		delete(rows, oldest)
	}
	if row.Trials >= 256 {
		row.Trials, row.Passed = row.Trials/2, row.Passed/2
	}
	row.Trials++
	if result.Outcome == "passed" {
		row.Passed++
	}
	row.Scope, row.Outcome, row.Last, row.LastMS = scope, result.Outcome, now.Unix(), result.ElapsedMS
	rows[key] = row
	if err := saveJSON(recoveryExperienceFile, rows); err != nil {
		Log("WARN", "Опыт восстановления: %v", err)
	}
}

func recoveryExperienceView() map[string]recoveryExperienceRow {
	recoveryExperience.Lock()
	defer recoveryExperience.Unlock()
	rows := make(map[string]recoveryExperienceRow, len(recoveryExperience.rows))
	for key, row := range recoveryExperience.rows {
		rows[key] = row
	}
	return rows
}

// Historical measurements only order candidates. They never certify readiness.
func rankRecoveryStrategies(ids []string, key func(string) string, rows map[string]recoveryExperienceRow, now time.Time) {
	scores := make(map[string]float64, len(ids))
	for _, id := range ids {
		row := rows[key(id)]
		if row.Last > 0 && !now.Before(time.Unix(row.Last, 0)) && now.Sub(time.Unix(row.Last, 0)) <= 30*24*time.Hour {
			scores[id] = float64(row.Passed+1)/float64(row.Trials+2) - 0.5
		}
	}
	sort.SliceStable(ids, func(i, j int) bool { return scores[ids[i]] > scores[ids[j]] })
}

type recoveryProviderView struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Probes     string             `json:"probes"`
	Search     bool               `json:"search"`
	Strategies []RecoveryStrategy `json:"strategies"`
}

func providerRecoveryStrategies(p EgressProvider) []RecoveryStrategy {
	if exit := p.Exit(); exit == nil || exit.Block {
		return nil
	}
	strategies := []RecoveryStrategy{{"route", "Проверка политики маршрутизации", "route"}}
	if adapter, ok := recoveryImplementation(p).(RecoveryStrategyAdapter); ok {
		strategies = append(strategies, adapter.RecoveryStrategies()...)
	}
	return strategies
}

func recoveryProvidersView() []recoveryProviderView {
	var rows []recoveryProviderView
	for _, p := range egressProviders() {
		strategies := providerRecoveryStrategies(p)
		if len(strategies) == 0 {
			continue
		}
		_, search := recoveryImplementation(p).(RecoverySearchAdapter)
		rows = append(rows, recoveryProviderView{p.ID(), p.Name(), recoveryBindingDescription(p), search, strategies})
	}
	return rows
}

func runRecoveryTrial(ctx context.Context, id string, req RecoveryTrialRequest) (RecoveryTrialResult, error) {
	if err := requireNoNetplanChange(); err != nil {
		return RecoveryTrialResult{}, err
	}
	p := findEgress(id)
	if p == nil {
		return RecoveryTrialResult{}, errors.New("неизвестный интернет-выход")
	}
	budget := currentResourceBudget()
	finish, ok := beginOptionalWork(budget.HTTPSDiagnostics, budget)
	if !ok {
		return RecoveryTrialResult{}, errors.New("ресурсный лимит диагностики исчерпан")
	}
	defer finish()
	for _, strategy := range providerRecoveryStrategies(p) {
		if strategy.ID != req.Strategy {
			continue
		}
		start := time.Now()
		var result RecoveryTrialResult
		var err error
		if strategy.Scope == "route" {
			var route map[string]string
			route, err = previewRoute(req.Client, id)
			if err == nil {
				result = RecoveryTrialResult{Outcome: "passed", Detail: fmt.Sprintf("Интерфейс %s, ревизия %s", route["device"], route["revision"])}
			}
		} else if adapter, ok := recoveryImplementation(p).(RecoveryStrategyAdapter); ok {
			result, err = adapter.TrialRecovery(ctx, req)
		}
		if err != nil {
			return result, err
		}
		if Sim {
			result.Outcome = "simulator"
		}
		result.ElapsedMS = time.Since(start).Milliseconds()
		recordRecoveryTrial(recoveryExperienceKey(id, strategy), strategy.Scope, result, time.Now())
		return result, nil
	}
	return RecoveryTrialResult{}, errors.New("стратегия отсутствует в каталоге выхода")
}
