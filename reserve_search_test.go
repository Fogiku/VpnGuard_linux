package main

import (
	"testing"
	"time"
)

func TestAutonomousReserveQueue(t *testing.T) {
	setup(t)
	m := zapret2{strat: []zStrategy{transportReserve}}
	now := time.Now()
	state := loadSearch(m.poolKey(transportReserve.Args), now)
	choices := m.searchQueue(0, now, state)
	if len(choices) < 3 || choices[0].distance != 1 {
		t.Fatalf("expected alternatives one edit away: %+v", choices)
	}
	seen := map[string]bool{reserveFamily(transportReserve.Args): true}
	for _, q := range choices {
		family := reserveFamily(q.profile.Args)
		if seen[family] || !eligiblePoolArgs(q.profile.Args) {
			t.Fatal(q.profile.Name)
		}
		seen[family] = true
	}
	family := reserveFamily(choices[0].profile.Args)
	state.record(family, false, false, now, false)
	state = loadSearch(state.Key, now)
	if state.Families[family].Failures != 0 || state.Attempts != 1 {
		t.Fatal(state)
	}
	for _, q := range m.searchQueue(0, now, state) {
		if reserveFamily(q.profile.Args) == family {
			t.Fatal("early retry")
		}
	}
	state.record(family, false, true, now.Add(time.Hour), false)
	if state.Repeats != 1 || state.Families[family].Failures != 1 || !state.FirstReserve.IsZero() {
		t.Fatal(state)
	}
	state.record(family, true, true, now.Add(9*time.Hour), false)
	if state.FirstReserve.IsZero() || state.Families[family].Failures != 0 {
		t.Fatal(state)
	}
}

func TestControlledServiceTrial(t *testing.T) {
	trial := strategyObservation{Steps: "fakeddisorder+quic_initial", Test: "reserve_browser_90s", Total: 1, Focus: "discord"}
	candidate := "Видео CDN · fakeddisorder / остальной TLS · fake"
	if !controlledTrial(candidate, []strategyObservation{trial}) {
		t.Fatal("expected to preserve the measured video method")
	}
	for _, focus := range []string{"video", ""} {
		trial.Focus = focus
		if controlledTrial(candidate, []strategyObservation{trial}) {
			t.Fatal("unsupported attribution", focus)
		}
	}
}

func TestEnduranceRetryIsBounded(t *testing.T) {
	setup(t)
	now := time.Now()
	s := loadSearch("lab", now)
	s.record("fakeddisorder", false, false, now, true)
	a := s.Families["fakeddisorder"]
	if !a.RetryEndurance || a.Failures != 0 || !a.Next.Equal(now.Add(time.Minute)) {
		t.Fatal(a)
	}
	s.record("fakeddisorder", false, false, now.Add(time.Minute), true)
	a = s.Families["fakeddisorder"]
	if a.RetryEndurance || !a.Next.Equal(now.Add(11*time.Minute)) {
		t.Fatal(a)
	}
}
