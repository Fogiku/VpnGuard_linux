package main

import (
	"context"
	"errors"
	"time"
)

func measureRecoveryTunnelApplication(ctx context.Context, id string, target applicationTarget) (RecoveryApplicationSearchResult, error) {
	result := RecoveryApplicationSearchResult{Outcome: "inconclusive"}
	var previous *RecoveryProof
	for i := 0; i < 3; i++ {
		if i != 0 {
			timer := time.NewTimer(15 * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return result, ctx.Err()
			case <-timer.C:
			}
		}
		rtMu.Lock()
		model := rt
		rtMu.Unlock()
		if model.Global.strictGeo() || requireNoNetplanChange() != nil {
			return result, errors.New("политика шлюза изменилась во время испытания")
		}
		resources, err := currentRouteResources()
		if err != nil {
			return result, err
		}
		byOwner := make(map[string]routeResource, len(resources))
		for _, resource := range resources {
			byOwner[resource.Owner] = resource
		}
		path, ok := resolveRecoveryProbePath(id, model, byOwner, target)
		if !ok || path.queued {
			return result, errors.New("совместимый маршрут VPN недоступен")
		}
		proof, ok := path.measure(ctx, target, previous, time.Now())
		if !ok || previous != nil && !sameRecoveryGeneration(previous, &proof) {
			return result, errors.New("поколение VPN изменилось или отсутствует свежая проба")
		}
		previous = &proof
		result.Strategy = draftHash(id + "\x00" + proof.Strategy + "\x00" + path.binding.iface)
		result.Candidate = append(result.Candidate, proof.Outcome)
	}
	result.CandidatePassed = countReachable(result.Candidate)
	result.Outcome = "no-improvement"
	if result.Candidate[0] == "responding" && result.Candidate[1] == "responding" && result.Candidate[2] == "responding" {
		result.Outcome = "qualified"
	}
	result.Detail = "Три независимые пробы через назначенный интерфейс за 30 секунд"
	return result, nil
}
