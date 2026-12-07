package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// RecoveryProbeTarget is an approved endpoint scoped to one address and
// transport. Adapters preserve certificate checks and route binding.
type RecoveryProbeTarget struct {
	URL, Host, Transport string
	Address              netip.AddrPort
}

// RecoveryProbeBinding describes the assigned policy route.
type RecoveryProbeBinding struct {
	Interface string
	Mark      uint32
}

// RecoveryProof represents one observation on one path. A cached result
// cannot count twice toward failover and may be revoked before its expiry.
type RecoveryProof struct {
	Outcome    string `json:"outcome"`
	Source     string `json:"source"`
	ObservedAt int64  `json:"observedAt"`
	ExpiresAt  int64  `json:"expiresAt"`
	Epoch      uint64 `json:"epoch,omitempty"`
	Strategy   string `json:"strategy,omitempty"`
}

// RecoveryProbeAdapter may replace the default bound application probe. A
// queued exit must implement this contract before it can serve as evidence.
type RecoveryProbeAdapter interface {
	SupportsRecoveryProbe(transport string) bool
	MeasureRecovery(context.Context, RecoveryProbeTarget, RecoveryProbeBinding, time.Time) (RecoveryProof, bool)
	ValidRecoveryProof(RecoveryProbeTarget, RecoveryProbeBinding, RecoveryProof, bool, time.Time) bool
}

// RecoveryStrategyIdentity invalidates observations when an adapter changes
// the protocol or profile while retaining its interface and routing mark.
type RecoveryStrategyIdentity interface {
	RecoveryStrategyIdentity() string
}

// RecoverySearchAdapter can schedule native, bounded background work after
// the controller confirms another exit for an application.
type RecoverySearchAdapter interface {
	RequestRecoverySearch()
}

func recoveryImplementation(p EgressProvider) any {
	if module, ok := p.(moduleEgress); ok {
		return module.Module
	}
	return p
}

func recoveryTarget(target applicationTarget) RecoveryProbeTarget {
	transport := target.policy.Transport
	if transport == "" {
		transport = "https"
	}
	return RecoveryProbeTarget{target.policy.URL, target.host, transport, target.addr}
}

func recoveryBinding(binding dnsEgressBinding) RecoveryProbeBinding {
	return RecoveryProbeBinding{binding.iface, binding.mark}
}

type recoveryProbePath struct {
	provider EgressProvider
	binding  dnsEgressBinding
	adapter  RecoveryProbeAdapter
	queued   bool
}

func resolveRecoveryProbePath(id string, model Routes, resources map[string]routeResource, target applicationTarget) (recoveryProbePath, bool) {
	p := findEgress(id)
	if p == nil || !p.Ready() || model.Policy[id].Disabled {
		return recoveryProbePath{}, false
	}
	exit := p.Exit()
	if exit == nil || exit.Block || exit.TCPOnly && target.policy.network() == "udp" ||
		!extraIfaceName.MatchString(exit.Iface) || exit.Iface == "lo" || resources[id].Mark == 0 {
		return recoveryProbePath{}, false
	}
	adapter, _ := recoveryImplementation(p).(RecoveryProbeAdapter)
	if exit.Queue && adapter == nil || adapter != nil && !adapter.SupportsRecoveryProbe(recoveryTarget(target).Transport) {
		return recoveryProbePath{}, false
	}
	return recoveryProbePath{p, dnsEgressBinding{iface: exit.Iface, mark: resources[id].Mark}, adapter, exit.Queue}, true
}

func recoveryIdentity(p EgressProvider) string {
	if identity, ok := recoveryImplementation(p).(RecoveryStrategyIdentity); ok {
		return identity.RecoveryStrategyIdentity()
	}
	return ""
}

func (p recoveryProbePath) measure(ctx context.Context, target applicationTarget, previous *RecoveryProof, now time.Time) (RecoveryProof, bool) {
	return p.measureSample(ctx, target, previous, now, nil)
}

func (p recoveryProbePath) measureSample(ctx context.Context, target applicationTarget, previous *RecoveryProof, now time.Time, sample *applicationProbeSample) (RecoveryProof, bool) {
	if p.adapter != nil {
		proof, ok := p.adapter.MeasureRecovery(ctx, recoveryTarget(target), recoveryBinding(p.binding), now)
		measuredAt := time.Now().Unix()
		if !ok || proof.Source == "" || proof.ObservedAt <= 0 || proof.ObservedAt > max(measuredAt, now.Unix()) || proof.ExpiresAt <= measuredAt ||
			sameRecoveryGeneration(previous, &proof) && proof.ObservedAt <= previous.ObservedAt {
			return RecoveryProof{}, false
		}
		return proof, true
	}
	strategy := recoveryIdentity(p.provider)
	var cause string
	if sample == nil {
		cause = probeApplication(ctx, target, p.binding)
	} else {
		*sample = measureApplicationQuality(ctx, target, p.binding)
		cause = sample.Outcome
	}
	observed := time.Now()
	if strategy != recoveryIdentity(p.provider) || ctx.Err() != nil {
		return RecoveryProof{}, false
	}
	return RecoveryProof{Outcome: cause, Source: recoveryTarget(target).Transport, ObservedAt: observed.Unix(),
		ExpiresAt: observed.Add(applicationEvidenceTTL).Unix(), Strategy: strategy}, true
}

// Measure cached paths first so no active probe is spent waiting for a new
// queue observation. Both proofs are required and both paths must differ.
func measureRecoveryPair(ctx context.Context, target applicationTarget, primary, reserve recoveryProbePath, previous applicationObservation, now time.Time) (applicationObservation, bool) {
	if primary.binding.iface == reserve.binding.iface && primary.queued == reserve.queued {
		return applicationObservation{}, false
	}
	paths := [2]recoveryProbePath{primary, reserve}
	old := [2]*RecoveryProof{previous.PrimaryProof, previous.ReserveProof}
	order := [2]int{0, 1}
	if reserve.adapter != nil && primary.adapter == nil {
		order = [2]int{1, 0}
	}
	var proofs [2]RecoveryProof
	for _, i := range order {
		var ok bool
		proofs[i], ok = paths[i].measure(ctx, target, old[i], now)
		if !ok {
			return applicationObservation{}, false
		}
	}
	r := applicationObservation{Primary: primary.provider.ID(), Reserve: reserve.provider.ID(),
		Cause: proofs[0].Outcome, Control: proofs[1].Outcome, Source: proofs[0].Source,
		At: time.Now().Unix(), PrimaryProof: &proofs[0], ReserveProof: &proofs[1],
		Endpoint: target.addr.String(), Host: target.host, Transport: recoveryTarget(target).Transport,
		PrimaryPath: fmt.Sprintf("%s/%d", primary.binding.iface, primary.binding.mark)}
	if reserve.adapter != nil {
		r.Source = proofs[1].Source
	}
	r.Revision = applicationRevision(target, r.Primary, r.Reserve, primary.binding, reserve.binding)
	return r, true
}

func validateRecoveryProof(id string, target applicationTarget, binding dnsEgressBinding, proof *RecoveryProof, reserve bool, now time.Time) (time.Time, bool) {
	if proof == nil {
		// In-memory legacy fixtures may omit the typed proof. Stored active
		// decisions are cleared at load and can only be renewed by new probes.
		return now.Add(applicationEvidenceTTL), true
	}
	until := time.Unix(proof.ExpiresAt, 0)
	if !until.After(now) || proof.ObservedAt > now.Unix() {
		return time.Time{}, false
	}
	p := findEgress(id)
	if p == nil {
		return time.Time{}, false
	}
	if adapter, ok := recoveryImplementation(p).(RecoveryProbeAdapter); ok {
		if !adapter.ValidRecoveryProof(recoveryTarget(target), recoveryBinding(binding), *proof, reserve, now) {
			return time.Time{}, false
		}
	} else if proof.Strategy != recoveryIdentity(p) {
		return time.Time{}, false
	}
	return until, true
}

func sameRecoveryGeneration(a, b *RecoveryProof) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Source == b.Source && a.Strategy == b.Strategy && a.Epoch == b.Epoch
}

func requestRecoverySearch(id string) {
	if adapter, ok := recoveryImplementation(findEgress(id)).(RecoverySearchAdapter); ok {
		adapter.RequestRecoverySearch()
	}
}

func recoveryBindingDescription(p EgressProvider) string {
	exit := p.Exit()
	if exit == nil || exit.Block {
		return ""
	}
	if adapter, ok := recoveryImplementation(p).(RecoveryProbeAdapter); ok {
		var transports []string
		for _, kind := range []string{"https", "quic", "dns-udp", "udp-echo", "source-a2s", "stun", "ntp"} {
			if adapter.SupportsRecoveryProbe(kind) {
				transports = append(transports, kind)
			}
		}
		return strings.Join(transports, ", ")
	}
	if exit.Queue {
		return ""
	}
	if exit.TCPOnly {
		return "https"
	}
	return "https, quic, dns-udp, udp-echo, source-a2s, stun, ntp"
}
