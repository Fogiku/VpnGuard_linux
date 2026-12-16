package main

import (
	"testing"
	"time"
)

func TestCandidateFailureFeedback(t *testing.T) {
	setup(t)
	now := time.Now()
	seed := jointMethods{"fake", "multisplit", "fakedsplit"}
	failure := searchObservation{At: now, Method: seed.profile().Name, Source: "reserve", Verdict: "paired", Focus: "discord", Checks: map[string]string{"dc_gateway": "ok", "dc_api": "fail", "yt_cdn": "ok"}}
	h := searchHistory{failure}
	next := h.jointNext(searchPlan(), nil, h.recentCandidateFailure(now))
	if len(next) == 0 {
		t.Fatal("no alternatives")
	}
	for _, p := range next {
		j, _ := readJoint(p.profile.Name)
		if j[0] != seed[0] || j[1] != seed[1] || j[2] == seed[2] {
			t.Fatal(j)
		}
	}
	h[0].Verdict = "shared"
	if h.recentCandidateFailure(now) != nil {
		t.Fatal("shared failure is not candidate evidence")
	}
}
