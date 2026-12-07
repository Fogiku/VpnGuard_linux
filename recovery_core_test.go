package main

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

type recoveryTestProvider struct {
	id, iface, strategy, outcome string
	queued, searched             bool
	epoch                        uint64
}

func (p *recoveryTestProvider) ID() string   { return p.id }
func (p *recoveryTestProvider) Name() string { return p.id }
func (p *recoveryTestProvider) Ready() bool  { return true }
func (p *recoveryTestProvider) Exit() *Exit  { return &Exit{Iface: p.iface, Queue: p.queued} }
func (p *recoveryTestProvider) SupportsRecoveryProbe(transport string) bool {
	return transport == "https"
}
func (p *recoveryTestProvider) MeasureRecovery(_ context.Context, _ RecoveryProbeTarget, _ RecoveryProbeBinding, now time.Time) (RecoveryProof, bool) {
	return RecoveryProof{Outcome: p.outcome, Source: p.id, ObservedAt: now.Unix(),
		ExpiresAt: now.Add(30 * time.Second).Unix(), Strategy: p.strategy, Epoch: p.epoch}, true
}
func (p *recoveryTestProvider) ValidRecoveryProof(_ RecoveryProbeTarget, binding RecoveryProbeBinding, proof RecoveryProof, _ bool, _ time.Time) bool {
	return p.iface == binding.Interface && p.epoch == proof.Epoch && p.strategy == proof.Strategy
}
func (p *recoveryTestProvider) RequestRecoverySearch() { p.searched = true }

func TestRecoveryProviderProofsAndController(t *testing.T) {
	old := registeredEgress
	t.Cleanup(func() { registeredEgress = old })
	primary := &recoveryTestProvider{id: "recovery-primary", iface: "wan-test", queued: true, outcome: "tls"}
	reserve := &recoveryTestProvider{id: "recovery-reserve", iface: "vpn-test", outcome: "responding"}
	for _, p := range []*recoveryTestProvider{primary, reserve} {
		if err := RegisterEgressProvider(p); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Truncate(time.Second)
	target := applicationTarget{policy: ApplicationPolicy{URL: "https://app.example/", Transport: "https"},
		host: "app.example", addr: netip.MustParseAddrPort("192.0.2.5:443")}
	resources := map[string]routeResource{primary.id: {Mark: 20}, reserve.id: {Mark: 21}}
	policy := ExitPolicy{Reserve: reserve.id}
	model := Routes{Policy: map[string]ExitPolicy{primary.id: policy}}
	a, aok := resolveRecoveryProbePath(primary.id, model, resources, target)
	b, bok := resolveRecoveryProbePath(reserve.id, model, resources, target)
	if !aok || !bok {
		t.Fatal("missing eligible recovery paths")
	}
	first, ok := measureRecoveryPair(t.Context(), target, a, b, applicationObservation{}, now)
	if !ok {
		t.Fatal("paired observation missing")
	}
	if _, ok := measureRecoveryPair(t.Context(), target, a, b, first, now); ok {
		t.Fatal("a cached proof counted twice")
	}
	second, ok := measureRecoveryPair(t.Context(), target, a, b, first, now.Add(time.Second))
	if !ok {
		t.Fatal("fresh observation rejected")
	}
	// The production clock records the pair at completion.
	first.At, second.At = now.Unix(), now.Unix()+1
	row := recordApplicationProbe(recordApplicationProbe(applicationObservation{}, first), second)
	if !row.Active {
		t.Fatal("two fresh observations did not activate application failover")
	}
	requestRecoverySearch(primary.id)
	if !primary.searched {
		t.Fatal("provider search was not notified")
	}
	key := applicationTargetKey("app", primary.id, reserve.id, target)
	c := adaptiveController{available: egressSnapshot{primary.id: {up: true}, reserve.id: {up: true}},
		interfaces: map[string]string{primary.id: primary.iface, reserve.id: reserve.iface}, now: now.Add(2 * time.Second), act: true}
	rows := map[string]applicationObservation{key: row}
	if got, end := c.confirmedApplicationReserve("app", target, primary.id, policy, resources, rows); got != reserve.id || !end.Equal(now.Add(31*time.Second)) {
		t.Fatalf("reserve=%s deadline=%s", got, end)
	}
	reserve.strategy = "new-protocol"
	if got, _ := c.confirmedApplicationReserve("app", target, primary.id, policy, resources, rows); got != "" {
		t.Fatal("prior proof survived a protocol change")
	}
	reserve.strategy = ""
	c.now = now.Add(31 * time.Second)
	if got, _ := c.confirmedApplicationReserve("app", target, primary.id, policy, resources, rows); got != "" {
		t.Fatal("expired proof still changes the policy")
	}
	target.policy.Transport = "quic"
	if _, ok := resolveRecoveryProbePath(primary.id, model, resources, target); ok {
		t.Fatal("HTTPS-only path accepted QUIC")
	}
}

func TestRecoveryExperiencePersistsAndDecays(t *testing.T) {
	oldDir, oldSim := DataDir, Sim
	recoveryExperience.Lock()
	oldRows := recoveryExperience.rows
	recoveryExperience.rows = nil
	recoveryExperience.Unlock()
	t.Cleanup(func() {
		DataDir, Sim = oldDir, oldSim
		recoveryExperience.Lock()
		recoveryExperience.rows = oldRows
		recoveryExperience.Unlock()
	})
	DataDir, Sim = t.TempDir(), false
	now := time.Now()
	key := func(id string) string { return recoveryExperienceKey("meduza", meduzaRecoveryStrategy(id, "")) }
	recordRecoveryTrial(key("good"), "maintenance", RecoveryTrialResult{Outcome: "passed", ElapsedMS: 44}, now)
	recordRecoveryTrial(key("bad"), "maintenance", RecoveryTrialResult{Outcome: "failed", ElapsedMS: 81}, now)
	recoveryExperience.Lock()
	recoveryExperience.rows = nil
	recoveryExperience.Unlock()
	loadRecoveryExperience()
	rows := recoveryExperienceView()
	if got := rows[key("good")]; got.Trials != 1 || got.Passed != 1 || got.LastMS != 44 {
		t.Fatalf("saved experience: %+v", got)
	}
	order := []string{"bad", "untested", "good"}
	rankRecoveryStrategies(order, key, rows, now)
	if order[0] != "good" || order[2] != "bad" {
		t.Fatalf("ranking %v", order)
	}
	order = []string{"bad", "untested", "good"}
	rankRecoveryStrategies(order, key, rows, now.Add(32*24*time.Hour))
	if order[0] != "bad" || order[2] != "good" {
		t.Fatalf("stale trial changed priority %v", order)
	}
}

func TestRecoveryTrialAcceptsOnlyPublishedProfile(t *testing.T) {
	setup(t)
	req := RecoveryTrialRequest{Strategy: "nfqueue:" + transportReserve.Name}
	result, err := runRecoveryTrial(t.Context(), "zapret", req)
	if err != nil || result.Outcome != "simulator" {
		t.Fatalf("declared transport strategy: %+v %v", result, err)
	}
	req.Strategy = "nfqueue:--lua-init=@outside.lua"
	if _, err := runRecoveryTrial(t.Context(), "zapret", req); err == nil {
		t.Fatal("trial accepted an undeclared strategy")
	}
}
