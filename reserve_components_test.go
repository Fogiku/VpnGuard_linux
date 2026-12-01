package main

import (
	"testing"
	"time"
)

func TestComponentPoolConfirmationAndAssembly(t *testing.T) {
	now := time.Now()
	p := armPool{}
	good := isolatedResult{Passed: true, Measured: true}
	for i, v := range referenceRecipe {
		p.update(i, v, good, now)
		if p.count(i, now) != 0 {
			t.Fatal("one observation")
		}
		p.update(i, v, good, now.Add(time.Hour))
	}
	at := now.Add(time.Hour)
	profiles := p.assemblies(at)
	if len(profiles) != 1 {
		t.Fatal(profiles)
	}
	r, ok := readRecipe(profiles[0].Args)
	if !ok || r != referenceRecipe || !eligiblePoolArgs(profiles[0].Args) {
		t.Fatal(r)
	}
	p.update(0, r[0], isolatedResult{}, at.Add(time.Minute))
	if p.count(0, at.Add(time.Minute)) != 1 {
		t.Fatal("infrastructure failure revoked proof")
	}
	if p.count(0, at.Add(25*time.Hour)) != 0 {
		t.Fatal("expired proof")
	}
	p.update(0, r[0], isolatedResult{Measured: true}, at.Add(2*time.Minute))
	if len(p.assemblies(at.Add(2*time.Minute))) != 0 {
		t.Fatal("failed component assembled")
	}
	if _, ok := readRecipe(profiles[0].Args + " --extra"); ok {
		t.Fatal("noncanonical profile")
	}
}
