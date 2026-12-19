package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type rateRecorder struct{ sizes []int }

func (r *rateRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	size, _ := strconv.Atoi(req.URL.Query().Get("bytes"))
	r.sizes = append(r.sizes, size)
	return &http.Response{StatusCode: 200, ProtoMajor: 3, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", size)))}, nil
}

func TestScreenPlanOptions(t *testing.T) {
	setup(t)
	lab := mod("strategies").(*strategyLab)
	if currentScreenPlan() != (screenSites|screenGateway|screenWeb) || scheduledNetwork() != 0 {
		t.Fatal("unexpected defaults")
	}
	set := func(key, value string) {
		t.Helper()
		if err := lab.Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"strategies.discordWeb", "strategies.video", "strategies.light", "strategies.gateway", "strategies.stun"} {
		set(key, "false")
	}
	if currentScreenPlan() != screenSites || lab.Set("strategies.sites", "false") == nil || lab.Set(screenAutoKey, "true") == nil {
		t.Fatal("empty plan allowed")
	}
	set("strategies.gateway", "true")
	gatewayConfig.values[screenAutoKey] = "true"
	if scheduledNetwork() != screenGateway|screenWeb || lab.Set("strategies.stun", "maybe") == nil {
		t.Fatal("invalid background plan")
	}
	set("strategies.sites", "false")
	if currentScreenPlan() != screenGateway || currentScreenPlan().windows() != 0 {
		t.Fatal("gateway-only should return immediately")
	}
	for _, p := range []screenPlan{screenGateway, screenLight, screenVideo, screenSTUN, screenVideo | screenSTUN} {
		r := &rateRecorder{}
		// The transport is synthetic. Scheduling delays on a busy test host
		// must not consume one of the six simulated transfer windows.
		var sample strategySample
		synctest.Test(t, func(t *testing.T) {
			sample = sampleNetwork(t.Context(), 20*time.Millisecond, nil, r, p)
		})
		sample.Hello = true
		if p&screenSTUN != 0 && sample.good() {
			t.Fatal("missing STUN replies counted")
		}
		if p&screenSTUN == 0 && !sample.good() {
			t.Fatalf("%d: %+v", p, sample)
		}
		n, size := 0, 40000
		if p&(screenVideo|screenLight) != 0 {
			n = 6
		}
		if p&screenVideo != 0 {
			size = 625000
		}
		if len(r.sizes) != n {
			t.Fatal(r.sizes)
		}
		for _, actual := range r.sizes {
			if actual != size {
				t.Fatal(r.sizes)
			}
		}
	}
}

func TestScreenQueueAndCancellation(t *testing.T) {
	setup(t)
	z := &zapret2{poolBusy: true, screenWaiting: true}
	l := &strategyLab{}
	network := z.mediaNetwork()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l.cancel = cancel
	started := make(chan bool, 1)
	go func() { started <- l.awaitSlot(ctx, z, network, currentScreenPlan()) }()
	deadline := time.Now().Add(4 * time.Second)
	for !strings.Contains(l.Status().Why, "резерва") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	z.tk.Lock()
	waiting := z.screenWaiting && z.poolBusy
	z.poolBusy = false
	z.tk.Unlock()
	if !waiting {
		t.Fatal("busy worker displaced")
	}
	select {
	case acquired := <-started:
		if !acquired {
			t.Fatal(l.Status())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("queue did not drain")
	}
	if !z.poolBusy || z.screenWaiting {
		t.Fatal("slot not acquired")
	}
	zapretTrialMu.Unlock()
	cancel()
	z.screenWaiting = true
	if l.awaitSlot(ctx, z, network, currentScreenPlan()) || !z.poolBusy || z.screenWaiting || l.cancel != nil {
		t.Fatal("cancel released another worker")
	}
}

func TestScreenCacheBySelection(t *testing.T) {
	setup(t)
	z := &zapret2{strat: builtinZapretStrategies()}
	network := z.mediaNetwork()
	p := z.strat[0]
	targets := []string{"example.org"}
	result := isolatedResult{Passed: true, Measured: true, Rows: [][]string{{"x"}}, Outcomes: []bool{true}, Screen: &strategySample{Plan: screenGateway, Hello: true}}
	plan := screenSites | screenGateway
	p.Screen = newScreenReport(p, network, plan, result, targets)
	now := time.Now()
	if !p.cachedScreen(network, plan, now) || p.cachedScreen(network, screenGateway, now) || p.cachedScreen(network, plan, now.Add(10*time.Minute)) || p.cachedScreen("other", plan, now) {
		t.Fatal("wrong cache scope")
	}
	p.Args += " changed"
	if p.cachedScreen(network, plan, now) {
		t.Fatal("changed candidate")
	}
	p = z.strat[0]
	result.Outcomes[0] = false
	if newScreenReport(p, network, plan, result, targets).good() {
		t.Fatal("ignored site failure")
	}
	result.Outcomes[0] = true
	result.Screen = nil
	if newScreenReport(p, network, plan, result, targets).good() || !newScreenReport(p, network, screenSites, result, targets).good() {
		t.Fatal("missing result counted as success")
	}
}

type networkCompareSys struct {
	Sys
	tested, confirmed int
	best              string
	fail              bool
}

func (s *networkCompareSys) Run(d time.Duration, input, command string, args ...string) (string, int) {
	var job struct {
		Compare     bool
		Args        []string
		NetworkPlan string
	}
	if input == "" || json.Unmarshal([]byte(input), &job) != nil || !job.Compare {
		return s.Sys.Run(d, input, command, args...)
	}
	best := strings.Join(job.Args, " ") == s.best
	result := isolatedResult{Measured: true, Passed: best, Rows: [][]string{{"a"}, {"b"}}, Outcomes: []bool{true, best}}
	if job.NetworkPlan != "" {
		s.tested++
		if job.NetworkPlan == "33" {
			result.Screen = &strategySample{Plan: screenGateway | screenWeb, API: true, CDN: true, Hello: !s.fail}
		}
	} else if best {
		s.confirmed++
	}
	raw, _ := json.Marshal(result)
	return string(raw), 0
}
func TestScheduledNetworkGatesCandidate(t *testing.T) {
	sim := setup(t)
	t.Cleanup(func() { S = sim })
	z := &zapret2{strat: builtinZapretStrategies()}
	if err := setConfigValues(map[string]string{"zapret.targets": "a.example,b.example", "zapret.videoCheck": "false", "zapret.reservePool": "false", "zapret.strategy": "", "zapret.compareRequest": "", screenAutoKey: "true", "strategies.stun": "false", "strategies.light": "false", "strategies.video": "false"}); err != nil {
		t.Fatal(err)
	}
	if !z.apply(0) {
		t.Fatal(z.startErr)
	}
	spy := &networkCompareSys{Sys: sim, best: z.strat[2].Args, fail: true}
	S = spy
	run := func() { z.tk.Lock(); defer z.tk.Unlock(); z.startComparison("", nil) }
	run()
	if z.running != z.strat[0].Name || spy.tested != 3 || spy.confirmed != 0 {
		t.Fatal(z.running, spy.tested, spy.confirmed, z.compareStatus)
	}
	spy.fail = false
	run()
	if z.running != z.strat[2].Name || spy.tested != 7 || spy.confirmed != 0 {
		t.Fatal(z.running, spy.tested, spy.confirmed, z.compareStatus)
	}
}
