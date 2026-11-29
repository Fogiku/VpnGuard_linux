package main

import "testing"

func TestConfirmedScoreChangesWinner(t *testing.T) {
	for _, tc := range []struct {
		scores        []int
		current, want int
	}{
		{[]int{19, 20, 21}, 0, 2},
		{[]int{19, 20, 18}, 0, 1},
		{[]int{21, 21, 20}, 1, 1},
		{[]int{0, 0}, 1, -1},
	} {
		if got := bestCheckedProfile(tc.scores, tc.current); got != tc.want {
			t.Fatalf("%v: got %d", tc, got)
		}
	}
}

func TestFallbackOrderUsesComparableScores(t *testing.T) {
	m := zapret2{strat: builtinZapretStrategies()}
	total := len(m.targets())
	for i, n := range []int{total, total - 2, total - 1, total - 3} {
		m.strat[i].Last = (siteCheck{passed: n, total: total}).summary()
	}
	if slots := m.reserveIndices(0); len(slots) != 3 || slots[0] != 2 {
		t.Fatal(slots)
	}
	if gatewayScore(m.strat[0].Last, total+1) != -1 || gatewayScore(m.strat[0].Last+"?", total) != -1 {
		t.Fatal("accepted incomparable result")
	}
}

func TestRecoveryIncludesProfilesOutsideDisplayedReserves(t *testing.T) {
	setup(t)
	if err := setCfg("zapret.reservePool", "false"); err != nil {
		t.Fatal(err)
	}
	m := zapret2{strat: builtinZapretStrategies()}
	m.strat = append(m.strat, zStrategy{Name: "additional", Args: "unique"})
	if slots, candidates := m.reserveIndices(0), m.recoveryIndices(0); len(slots) != 3 || len(candidates) != 4 || candidates[3] != 4 {
		t.Fatalf("slots %v, candidates %v", slots, candidates)
	}
}
