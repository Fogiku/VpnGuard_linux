package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func jointFixture(plan screenPlan) isolatedResult {
	r := isolatedResult{Measured: true, Passed: true, Screen: &strategySample{Plan: plan & screenNetwork, Windows: plan.windows(), Replies: plan.windows(), Hello: true, API: true, CDN: true, RTT: 22, Jitter: 0.4}}
	for range screenTargets(plan) {
		r.Outcomes = append(r.Outcomes, true)
		r.Rows = append(r.Rows, []string{"ok"})
	}
	if plan&screenPlayback != 0 {
		r.PlaybackMS, r.MediaBytes = 90000, 1<<20
		r.Stages = map[string]string{"control": "ok", "yt_playback": "ok", "dc_gateway": "ok"}
	}
	return r
}

func TestJointPlanSearch(t *testing.T) {
	setup(t)
	gatewayConfig.values["strategies.stun"] = "true"
	plan := discordSearchPlan | screenJoint | screenPlayback
	z := &zapret2{strat: []zStrategy{transportReserve}, running: transportReserve.Name}
	network := z.mediaNetwork()
	lab := &strategyLab{jointPlan: plan, generated: map[string]string{}}
	initial := jointMethods{tlsOptions[0], tlsOptions[0], tlsOptions[0]}
	seen := map[jointMethods]bool{}
	var video string
	run := func(ctx context.Context, p zStrategy, sel screenPlan) isolatedResult {
		j, ok := readJoint(p.Name)
		if !ok || seen[j] || !eligiblePoolArgs(p.Args) || eligiblePoolArgs(p.Args+" --extra") || sel != plan {
			t.Fatal(j, ok)
		}
		seen[j] = true
		r := jointFixture(plan)
		switch len(seen) {
		case 1:
			if j != initial {
				t.Fatal(j)
			}
			r.Stages["yt_playback"] = "fail"
			r.Screen.API = false
		case 2:
			if j[0] == initial[0] || j[1] != initial[1] || j[2] != initial[2] {
				t.Fatal("wrong first component", j)
			}
			video = j[0]
			r.Screen.API = false
		case 3:
			if j[0] != video || j[1] != initial[1] || j[2] == initial[2] {
				t.Fatal("lost video setting", j)
			}
			r.Stages["yt_playback"] = "fail"
		case 4:
			if j[0] != video || j[1] != initial[1] || j[2] == initial[2] {
				t.Fatal("regression accepted", j)
			}
		default:
			t.Fatal("did not stop after success")
		}
		return r
	}
	zapretTrialMu.Lock()
	lab.screen(t.Context(), z, nil, network, plan, false, run)
	if len(seen) != 4 || len(z.strat) != 2 || z.running != transportReserve.Name || z.poolBusy || len(lab.rejected) != 3 {
		t.Fatal(lab.Status(), len(seen), len(z.strat))
	}
	winner := z.strat[1]
	if winner.Proof != nil || winner.Qualified || !winner.Screen.good() {
		t.Fatal("proof or screen")
	}
	h := readSearchHistory(network, time.Now())
	var trials searchHistory
	for _, o := range h {
		if o.Source == "joint" {
			trials = append(trials, o)
		}
	}
	if len(trials) != 4 || trials[3].Compared != trials[1].Method || !strings.Contains(trials[2].Delta, "− YouTube") || !strings.Contains(trials[3].Delta, "+ Discord") {
		t.Fatal(trials)
	}
	if len(readSearchHistory(network+"other", time.Now())) != 0 || len(readSearchHistory(network, time.Now().Add(24*time.Hour))) != 0 {
		t.Fatal("scope")
	}
	zapretTrialMu.Lock()
	lab.screen(t.Context(), z, nil, network, plan, false, run)
	if len(seen) != 4 || !strings.Contains(lab.Status().State, "свежий") {
		t.Fatal(lab.Status())
	}
	q := z.searchQueue(0, time.Now(), loadSearch("new", time.Now()))
	if len(q) == 0 || q[0].profile.Name != winner.Name {
		t.Fatal("reserve did not prioritize the joint result")
	}
}

func TestJointStopsOnMissingPlayback(t *testing.T) {
	setup(t)
	gatewayConfig.values["strategies.stun"] = "true"
	plan := discordSearchPlan | screenJoint | screenPlayback
	z := &zapret2{strat: builtinZapretStrategies()}
	lab := &strategyLab{jointPlan: plan, generated: map[string]string{}}
	count := 0
	zapretTrialMu.Lock()
	lab.screen(t.Context(), z, nil, z.mediaNetwork(), plan, true, func(ctx context.Context, p zStrategy, plan screenPlan) isolatedResult {
		count++
		r := jointFixture(plan)
		r.Stages = nil
		r.BrowserDetail = "Xvfb"
		return r
	})
	if count != 1 || len(z.strat) != 4 || !strings.Contains(lab.Status().Why, "Xvfb") {
		t.Fatal(count, lab.Status())
	}
}

func TestSearchDiagnosisPrivacy(t *testing.T) {
	setup(t)
	p := transportReserve
	now := time.Now()
	targets := []string{"https://gateway.discord.gg", "https://private.example/path?secret=1", "ytvideo"}
	r := isolatedResult{Measured: true, Outcomes: []bool{true, true, true}, Rows: [][]string{{}, {}, {}}, Detail: targets[1]}
	o := observeSearch(p, "lab", screenSites, r, targets, "", now)
	h := searchHistory{o}
	if priority, _ := h.priority(p, "", now); priority > 0 || o.Checks["dc_gateway"] != "" {
		t.Fatal("HTTP mistaken for WSS")
	}
	r.Stages = map[string]string{"dc_gateway": "fail", "yt_short": "ok", targets[1]: "fail"}
	r.Paired = true
	r.Focus = "discord"
	r.SiteOutcomes = r.Outcomes
	o = observeSearch(p, "reserve", screenSites, r, targets, "", now)
	if o.Verdict != "paired" || o.Checks["yt_short"] != "ok" || o.Checks["dc_gateway"] != "fail" {
		t.Fatal(o)
	}
	raw, _ := json.Marshal(searchHistory{o}.forModel())
	if strings.Contains(string(raw), "private.example") || !strings.Contains(string(raw), "dc_gateway") {
		t.Fatal(string(raw))
	}
	r.Common = true
	o = observeSearch(p, "reserve", screenSites, r, targets, "", now)
	if priority, _ := (searchHistory{o}).priority(p, "", now); priority < 0 || o.Verdict != "shared" {
		t.Fatal(o)
	}
}

func TestSharedLoadControl(t *testing.T) {
	setup(t)
	z := &zapret2{}
	network := z.mediaNetwork()
	plan := screenSites | screenGateway | loadBits
	run := 0
	direct := func(ctx context.Context, load screenPlan) isolatedResult {
		if load != loadBits {
			t.Fatal(load)
		}
		run++
		return isolatedResult{Measured: true, Screen: &strategySample{Plan: load, Windows: 12}}
	}
	for i, p := range builtinZapretStrategies()[:3] {
		r := isolatedResult{Measured: true, Screen: &strategySample{Plan: plan & screenNetwork, Hello: true, Windows: 12}}
		o := observeSearch(p, "lab", plan, r, nil, "", time.Now())
		if err := rememberSearch(network, o, ""); err != nil {
			t.Fatal(err)
		}
		if z.controlLoad(t.Context(), network, plan, direct) != (i == 2) {
			t.Fatal(i)
		}
	}
	now := time.Now()
	h := readSearchHistory(network, now)
	if run != 1 || !h.loadPause(plan, now) || h.loadPause(plan, now.Add(31*time.Minute)) || h.loadPause(discordSearchPlan, now) || h.needsLoadControl(plan, now) {
		t.Fatal(run)
	}
	if (searchHistory{h[len(h)-2], h[len(h)-2], h[len(h)-2]}).needsLoadControl(plan, now) {
		t.Fatal("same method counted three times")
	}
}

func TestJointSingleChangeAndControl(t *testing.T) {
	plan := screenJoint | discordSearchPlan
	seed := jointMethods{tlsOptions[0], tlsOptions[0], tlsOptions[0]}
	for i, stage := range []string{"yt_cdn", "yt_player", "dc_api"} {
		o := searchObservation{Method: seed.profile().Name, Checks: map[string]string{stage: "fail"}}
		o.classify()
		options := searchHistory{}.jointNext(plan, nil, &o)
		if len(options) != 5 {
			t.Fatal(stage, len(options))
		}
		for _, q := range options {
			j, _ := readJoint(q.profile.Name)
			if j[i] == seed[i] {
				t.Fatal(q)
			}
			j[i] = seed[i]
			if j != seed {
				t.Fatal("changed unaffected component")
			}
		}
	}
	if len(jointNames) != 216 {
		t.Fatal(len(jointNames))
	}
}
