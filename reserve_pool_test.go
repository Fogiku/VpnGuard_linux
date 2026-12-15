package main

import (
	"slices"
	"testing"
	"time"
)

func TestPoolAdmissionAndExpiry(t *testing.T) {
	setup(t)
	now := time.Now()
	m := &zapret2{strat: builtinZapretStrategies()}
	for i := range m.strat {
		m.strat[i].Proof = &reserveProof{Key: m.poolKey(m.strat[i].Args), Checked: now, Passed: true}
	}
	m.strat = append(m.strat, m.strat[0], m.strat[1], zStrategy{Name: "legacy", Last: "21/21", Qualified: true})
	if got := m.poolSlots(0, now); !slices.Equal(got, []int{1, 2, 3}) {
		t.Fatal(got)
	}
	m.strat[2].Proof.Passed = false
	m.strat[3].Proof.Checked = now.Add(-24 * time.Hour)
	m.strat[1].Proof.Key = "old target list"
	if got := m.poolSlots(0, now); len(got) != 0 {
		t.Fatal(got)
	}
	m.strat[1].Proof.Key = m.poolKey(m.strat[1].Args)
	if got := m.poolSlots(0, now); !slices.Equal(got, []int{1}) {
		t.Fatal(got)
	}
}

func TestPoolWorkerProfileLanguage(t *testing.T) {
	for _, s := range builtinZapretStrategies() {
		if !eligiblePoolArgs(s.Args) {
			t.Fatal(s.Name)
		}
	}
	p, err := compileDraftSteps([]string{"multisplit", "fake"})
	if err != nil || !eligiblePoolArgs(p) || eligiblePoolArgs(p+" --lua-init=other") {
		t.Fatal("profile validation")
	}
}

func TestProfileFailureRetention(t *testing.T) {
	var s zStrategy
	now := time.Unix(1700000000, 0)
	if s.failureExpired("a", false, now) || s.failureExpired("a", false, now.Add(72*time.Hour)) || !s.failureExpired("a", false, now.Add(73*time.Hour)) {
		t.Fatal("failure window")
	}
	if s.failureExpired("b", false, now.Add(74*time.Hour)) || s.failureExpired("b", true, now.Add(75*time.Hour)) || s.failureExpired("b", false, now.Add(80*time.Hour)) {
		t.Fatal("changed targets or successful check must reset window")
	}
}

func TestDistinctReserveFamilies(t *testing.T) {
	setup(t)
	a, _ := compileDraftSteps([]string{"fake", "multisplit"})
	b, _ := compileDraftSteps([]string{"multisplit", "fake"})
	c, err := compileDraftSteps([]string{"fakedsplit", "quic_initial"})
	if err != nil || c != transportReserve.Args || strategySteps(c) != "fakedsplit+quic_initial" || reserveFamily(a) != reserveFamily(b) || reserveFamily(a) == reserveFamily(c) {
		t.Fatal(a, b, c, err)
	}
	if _, err := compileDraftSteps([]string{"quic_initial", "fake"}); err == nil {
		t.Fatal("QUIC accepted before TLS")
	}
	now := time.Now()
	m := zapret2{strat: []zStrategy{{Args: a}, {Args: b}, {Args: c}}}
	for i := range m.strat {
		m.strat[i].Proof = &reserveProof{Key: m.poolKey(m.strat[i].Args), Checked: now, Passed: true}
	}
	if got := m.poolSlots(0, now); !slices.Equal(got, []int{2}) {
		t.Fatal(got)
	}
}
