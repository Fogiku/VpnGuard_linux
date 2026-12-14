package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

var egressRecoveryAttempts atomic.Uint64

func primaryDegraded(primary EgressProvider, latest, previous []qualityResult, target string, now int64) bool {
	if primary == nil || !primary.Ready() || primary.Exit() == nil {
		return false
	}
	iface := primary.Exit().Iface
	degradedAt := func(samples []qualityResult) int64 {
		for _, sample := range samples {
			if sample.ID == primary.ID() && sample.Iface == iface && sample.Target == target &&
				sample.At <= now && now-sample.At <= int64(egressSampleMaxAge/time.Second) &&
				sample.Sent > 0 && sample.Received > 0 && sample.Loss != nil && *sample.Loss >= 20 {
				return sample.At
			}
		}
		return 0
	}
	first, second := degradedAt(previous), degradedAt(latest)
	return first > 0 && second > first
}

func maintainEgressStandby(model Routes, providers map[string]EgressProvider, now time.Time) {
	prewarm := cfgBool("net.autoPrewarmEgress", false) && cfgBool("net.qualityEnabled", true)
	heal := cfgBool("net.selfHealEgress", false)
	if !prewarm && !heal {
		// Prepared services can still be returned to cold after a config edit.
		for _, provider := range providers {
			if warm, ok := provider.(EgressPrewarmProvider); ok && warm.PreparedSince() != 0 {
				maintainPreparedStandbys(model, providers, nil, now, false)
				break
			}
		}
		return
	}
	needed := map[string]bool{}
	if prewarm {
		newest, previous := recentEgressSamples()
		target := cfg("net.qualityIP", "1.1.1.1")
		for _, configured := range usedEgressIDs(model) {
			primary, policy := standbyPolicy(model, configured)
			if model.Policy[primary].Disabled || !primaryDegraded(providers[primary], newest, previous, target, now.Unix()) {
				continue
			}
			hasHot := false
			for _, id := range policy.ReserveIDs() {
				hasHot = hasHot || !model.Policy[id].Disabled && providers[id] != nil && providers[id].Ready()
			}
			if hasHot {
				continue
			}
			for _, id := range policy.ReserveIDs() {
				warm, ok := providers[id].(EgressPrewarmProvider)
				if ok && !model.Policy[id].Disabled && warm.Standby().CanWake {
					needed[id] = true
					break
				}
			}
		}
	}
	maintainPreparedStandbys(model, providers, needed, now, heal)
}

func maintainPreparedStandbys(model Routes, providers map[string]EgressProvider, needed map[string]bool, now time.Time, heal bool) {
	ids := make([]string, 0, len(providers))
	for id := range providers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		provider := providers[id]
		warm, warmOK := provider.(EgressPrewarmProvider)
		switch {
		case warmOK && warm.PreparedSince() != 0 && !needed[id] && now.Unix()-warm.PreparedSince() >= 90:
			if allow("egress.cool."+id, 1, 30*time.Second) {
				if err := warm.CoolStandby(); err != nil {
					Log("WARN", "Остановка подготовленного выхода %s: %v", id, err)
				}
				return
			}
		case warmOK && needed[id] && warm.Standby().State == "cold":
			budget := currentResourceBudget()
			finish, ok := beginOptionalWork(budget.Prewarm, budget)
			if ok {
				defer finish()
				if allow("egress.prewarm."+id, 1, 2*time.Minute) {
					if err := warm.PrepareStandby(now); err != nil {
						Log("WARN", "Подготовка выхода %s: %v", id, err)
					}
					return
				}
			}
		}
		if recovery, ok := provider.(EgressRecoveryProvider); heal && ok && !model.Policy[id].Disabled &&
			recovery.RecoveryNeeded() && allow("egress.repair."+id, 1, 5*time.Minute) {
			egressRecoveryAttempts.Add(1)
			if err := recovery.RecoverStandby(); err != nil {
				Log("WARN", "Восстановление выхода %s: %v", id, err)
			}
			return
		}
	}
}

// An explicit successful inventory distinguishes deletion from permission
// errors. Recheck under the transaction lease before reinstalling anything.
func ownedRouteTableMissing() bool {
	out, code := S.Run(3*time.Second, "", "nft", "list", "tables")
	if code != 0 {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Join(strings.Fields(line), " ") == "table inet vpnguard" {
			return false
		}
	}
	return true
}

func repairOwnedRouteTable() error {
	applyMu.Lock()
	defer applyMu.Unlock()
	if routeCounterRevision.Load() == 0 || routesStarting.Load() {
		return nil
	}
	return routeOperation("восстановление таблицы VpnGuard", false, false, func() error {
		if !ownedRouteTableMissing() {
			return nil
		}
		egressRecoveryAttempts.Add(1)
		applied, appliedIP = "", ""
		if err := applyLocked("восстановление таблицы VpnGuard"); err != nil {
			return fmt.Errorf("восстановление таблицы VpnGuard: %w", err)
		}
		return markWGBootGuardReady()
	})
}

func startEgressRecovery(ctx context.Context) {
	if Sim {
		return
	}
	workers.Go(func() {
		timer := time.NewTicker(20 * time.Second)
		defer timer.Stop()
		absent := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if !cfgBool("net.selfHealEgress", false) || routesStarting.Load() {
					absent = false
					continue
				}
				missing := ownedRouteTableMissing()
				if missing && absent && allow("egress.repair.nft", 1, 2*time.Minute) {
					if err := repairOwnedRouteTable(); err != nil {
						Log("WARN", "%v", err)
					}
				}
				absent = missing
			}
		}
	})
}
