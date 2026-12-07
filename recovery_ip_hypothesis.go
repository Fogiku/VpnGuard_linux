package main

import (
	"context"
	"net/netip"
)

// Only existing policy targets with recent paired controls can enter this
// check. It never enumerates addresses or ports.
func verifyRecoveryIPHypothesis(ctx context.Context, plan applicationProbePlan, row applicationObservation) RecoveryApplicationSearchResult {
	result := RecoveryApplicationSearchResult{Outcome: "ip-inconclusive", Detail: "Недостаточно контрольных целей для проверки IPv4"}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	resources, err := currentRouteResources()
	if err != nil {
		return result
	}
	bindings := make(map[string]routeResource, len(resources))
	for _, resource := range resources {
		bindings[resource.Owner] = resource
	}
	byKey := applicationEvidenceView()
	current, okMain := resolveRecoveryProbePath("direct", model, bindings, plan.target)
	control, okControl := resolveRecoveryProbePath(plan.reserve, model, bindings, plan.target)
	if !okMain || !okControl || control.queued || current.binding.iface == control.binding.iface {
		return result
	}
	var sameIP, alternateIP applicationTarget
	for key, other := range byKey {
		if !comparableApplicationObservation(row, other) || other.Transport != "https" || other.Control != "responding" {
			continue
		}
		endpoint, _ := netip.ParseAddrPort(other.Endpoint)
		otherPort := endpoint.Addr() == plan.target.addr.Addr() && endpoint.Port() != plan.target.addr.Port()
		otherAddress := endpoint.Addr() != plan.target.addr.Addr() && endpoint.Port() == plan.target.addr.Port() && other.Host == row.Host
		if !endpoint.IsValid() || !otherPort && !otherAddress {
			continue
		}
		approved, ok := resolveApplicationSearchPlan(key)
		if !ok || approved.reserve != plan.reserve || approved.target.addr != endpoint || approved.target.policy.Country != "" {
			continue
		}
		if otherPort {
			sameIP = approved.target
		} else {
			alternateIP = approved.target
		}
		if sameIP.addr.IsValid() && alternateIP.addr.IsValid() {
			break
		}
	}
	if !sameIP.addr.IsValid() {
		return result
	}
	for _, endpoint := range []applicationTarget{plan.target, sameIP} {
		result.Direct = append(result.Direct, probeApplication(ctx, endpoint, current.binding))
		result.Candidate = append(result.Candidate, probeApplication(ctx, endpoint, control.binding))
	}
	if tcpReachabilityFailure(result.Direct[0]) && tcpReachabilityFailure(result.Direct[1]) &&
		result.Candidate[0] == "responding" && result.Candidate[1] == "responding" {
		result.Outcome = "ip-path-suspected"
		result.Detail = "Два порта IPv4 недоступны на WAN и отвечают через контрольный выход"
		if alternateIP.addr.IsValid() && probeApplication(ctx, alternateIP, current.binding) == "responding" {
			result.Outcome = "ip-address-selective"
			result.Detail = "Два порта IPv4 недоступны на WAN, тот же домен отвечает с другого IPv4"
		}
	} else {
		result.Outcome = "ip-not-reproduced"
		result.Detail = "Избирательная недоступность двух портов IPv4 не воспроизвелась"
	}
	return result
}
