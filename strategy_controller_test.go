package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLifecycleRecoveryArchive(t *testing.T) {
	setup(t)
	now := time.Now().UTC()
	b, err := readLedger("demo", now)
	if err != nil {
		t.Fatal(err)
	}
	p := transportReserve
	r := b.add(p, "seed", "fixture", now)
	run := func(result string) { b.begin(r, now); b.finish(r, result, "test", now) }
	run(testPass)
	if r.Status != verifiedState || r.Next.Sub(now) > 24*time.Hour {
		t.Fatal(r)
	}
	b.move(r, reserveState, "selected", now)
	now = r.Next
	run(testFail)
	if r.Status != retryState || r.Next.Sub(now) != 10*time.Minute || r.Retries != 0 {
		t.Fatal(r)
	}
	now = r.Next
	b.begin(r, now)
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	b, err = readLedger("demo", now)
	if err != nil {
		t.Fatal(err)
	}
	r = b.Rows[draftHash(p.Args)]
	if r.Status != retryState || r.Failures != 1 || r.Next.After(now) {
		t.Fatal(r)
	}
	for _, result := range []string{testUnclear, testError} {
		run(result)
		if r.Failures != 1 || r.Retries != 0 || r.Status != retryState {
			t.Fatal(r)
		}
		now = r.Next
	}
	for retry := 1; retry <= 3; retry++ {
		run(testFail)
		if r.Retries != retry || r.Failures != retry+1 {
			t.Fatal(r)
		}
		if retry < 3 && (r.Status != retryState || r.Next.Sub(now) != 10*time.Minute) {
			t.Fatal(r)
		}
		if retry == 3 && (r.Status != problemState || r.Next.Sub(now) != 24*time.Hour) {
			t.Fatal(r)
		}
		now = r.Next
	}
	saved := *r
	run(testFail)
	if r.Status != archivedState || r.Args != p.Args || r.Failures != 5 || !r.Next.IsZero() {
		t.Fatal(r)
	}
	*r = saved
	run(testPass)
	if r.Status != verifiedState || r.Retries != 0 || r.Failures != 4 || r.Passes != 2 {
		t.Fatal(r)
	}
	if err := os.WriteFile(filepath.Join(DataDir, ledgerFile("demo")), []byte(`{"Schema":9}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLedger("demo", now); err == nil {
		t.Fatal("future schema overwritten")
	}
}
func completedSample() isolatedResult {
	sample := jointFixture(fullPlan)
	sample.PlaybackMS, sample.MediaBytes = 90000, 1<<20
	for _, key := range []string{"control", "dc_gateway", "dc_api", "dc_cdn", "yt_home"} {
		sample.Screen.Traces = append(sample.Screen.Traces, serviceTrace{Stage: key, Status: testPass})
	}
	return sample
}
func TestFullQualificationAndWithdrawal(t *testing.T) {
	setup(t)
	z := &zapret2{strat: builtinZapretStrategies(), running: "fake"}
	now := time.Now().UTC()
	b, _ := readLedger(z.mediaNetwork(), now)
	targets := screenTargets(fullPlan)
	p := transportReserve
	record := b.add(p, "seed", "test", now)
	success := completedSample()
	gateway := completedSample()
	gateway.Screen.Hello = false
	missing := completedSample()
	missing.Stages = nil
	shared := completedSample()
	shared.Screen.Traces[0].Status = testTimeout
	limited := completedSample()
	limited.Screen.Traces[2].HTTP = 429
	playback := completedSample()
	playback.Stages["yt_playback"] = "fail"
	for _, tc := range []struct {
		name, want string
		results    []isolatedResult
	}{
		{"no measurement", testError, []isolatedResult{{}}},
		{"no browser", testError, []isolatedResult{missing}},
		{"general outage", testUnclear, []isolatedResult{shared}},
		{"rate limit", testUnclear, []isolatedResult{limited}},
		{"reference also failed", testUnclear, []isolatedResult{gateway, gateway}},
		{"repeat fails", testFail, []isolatedResult{success, playback, success}},
		{"two passes", testPass, []isolatedResult{success, success}},
		{"withdraw reserve", testFail, []isolatedResult{gateway, success}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := 0
			q := qualifyProfile(t.Context(), p, z.strat[0].Args, targets, "", func(ctx context.Context, args string, _ []string, _, _ string, plan screenPlan) isolatedResult {
				if i >= len(tc.results) || plan != fullPlan {
					t.Fatal("unexpected attempt", i, plan)
				}
				i++
				return tc.results[i-1]
			})
			if q.result != tc.want || i != len(tc.results) {
				t.Fatal(q.result, i)
			}
			b.begin(record, now)
			z.recordQualification(b, record, p, q, targets, now)
			slots := z.poolSlots(0, now)
			if (len(slots) == 1) != (tc.want == testPass) || z.running != "fake" {
				t.Fatal("wrong reserve", slots, z.running)
			}
			if tc.name == "withdraw reserve" && record.Status != retryState {
				t.Fatal(record)
			}
			now = now.Add(time.Minute)
		})
	}
}
func TestControllerPlanBudgetDiversityAndEpoch(t *testing.T) {
	setup(t)
	z := &zapret2{strat: builtinZapretStrategies()}
	now := time.Now().UTC()
	b, _ := readLedger(z.mediaNetwork(), now)
	if job := z.schedule(b, now); job.kind != "Диагностика" {
		t.Fatal(job)
	}
	sample := completedSample().Screen
	if !b.baseline(sample, now) {
		t.Fatal("missing initial baseline")
	}
	b.NextBaseline = now.Add(time.Hour)
	if job := z.schedule(b, now); job.kind != "blockcheck2" {
		t.Fatal(job)
	}
	b.NextDiscovery = now.Add(24 * time.Hour)
	b.Suggestions = map[string][]string{"discord.com https_tls12": {"fake", "unknown"}, "www.youtube.com https_tls13": {"multisplit"}}
	job := z.schedule(b, now)
	if job.record == nil || job.record.Source != "blockcheck2" || !eligiblePoolArgs(job.record.Args) {
		t.Fatal(job)
	}
	b.begin(job.record, now)
	b.finish(job.record, testFail, "failure", now)
	if next := z.schedule(b, now); next.record == nil || next.record == job.record {
		t.Fatal(next)
	}
	b.Used = maxHourlyCandidates
	if next := z.schedule(b, now); next.kind != "" {
		t.Fatal("budget", next)
	}
	job.record.Status = retryState
	job.record.Next = now
	if next := z.schedule(b, now); next.record != job.record {
		t.Fatal("retry starved", next)
	}
	sample.Traces[1].Status = testTimeout
	if !b.baseline(sample, now) || b.Epoch != 0 || b.Pending == "" {
		t.Fatal("single change")
	}
	if !b.baseline(sample, now) || b.Epoch != 1 || !b.NextDiscovery.IsZero() {
		t.Fatal("change not recognized")
	}
	sample.Traces[0].Status = testTimeout
	if b.baseline(sample, now) {
		t.Fatal("bad control")
	}
	recipe := referenceRecipe
	recipe[3] = "1"
	if diversityKey(recipe.profile().Args) != diversityKey(referenceRecipe.profile().Args) {
		t.Fatal("repeat parameter counted as a new family")
	}
}
func TestHourlyCandidateBudget(t *testing.T) {
	setup(t)
	now := time.Now().UTC()
	b, err := readLedger("budget", now)
	if err != nil {
		t.Fatal(err)
	}
	b.Signature = "baseline"
	b.NextBaseline = now.Add(2 * time.Hour)
	b.Reset = now.Add(time.Hour)
	b.add(transportReserve, "seed", "test", now)
	m := &zapret2{strat: builtinZapretStrategies()}
	m.controller.book = b
	field := func() Field {
		t.Helper()
		for _, f := range controllerFields() {
			if f.Key == "strategies.budget" {
				return f
			}
		}
		t.Fatal("missing budget setting")
		return Field{}
	}
	if f := field(); f.Value != "120" || f.Help != "От 1 до 120" {
		t.Fatal(f)
	}
	set := func(value string) {
		t.Helper()
		if ok, err := m.configureController("strategies.budget", value); !ok || err != nil {
			t.Fatal(value, err)
		}
	}
	b.Used = 6
	if next := m.schedule(b, now); next.record == nil {
		t.Fatal("old default still blocks search")
	}
	set("6")
	if next := m.schedule(b, now); next.kind != "" || !m.poolNext.Equal(b.Reset) {
		t.Fatal("explicit limit ignored", next)
	}
	set("120")
	if next := m.schedule(b, now); next.record == nil || b.Used != 6 {
		t.Fatal("raising limit must release the wait and retain usage")
	}
	for _, value := range []string{"0", "121"} {
		if ok, err := m.configureController("strategies.budget", value); !ok || err == nil {
			t.Fatal("invalid limit accepted", value)
		}
	}
	b.Used = 119
	if next := m.schedule(b, now); next.record == nil {
		t.Fatal("120th trial blocked")
	}
	b.Used = 120
	if next := m.schedule(b, now); next.kind != "" {
		t.Fatal("121st trial allowed")
	}
	found := false
	for _, row := range m.controllerTables(now)[0].Rows {
		if row[0] == "Потрачено из часового лимита" {
			found = row[1] == "120 / 120"
		}
	}
	if !found {
		t.Fatal("incorrect usage in dashboard")
	}
	if next := m.schedule(b, now.Add(time.Hour)); next.record == nil || b.Used != 0 {
		t.Fatal("hourly reset failed")
	}
}

func TestStrategyControllerSettingsAndStop(t *testing.T) {
	setup(t)
	m := &zapret2{}
	for _, o := range controllerOptions {
		if ok, err := m.configureController(o.key, "-1"); !ok || err == nil {
			t.Fatal(o)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m.controller.cancel = cancel
	if ok, err := m.configureController("zapret.reservePool", "false"); !ok || err != nil || ctx.Err() == nil {
		t.Fatal("not stopped")
	}
	if ok, err := m.configureController("strategies.count", "5"); !ok || err != nil || reserveTarget() != 5 {
		t.Fatal("settings not applied")
	}
}
func TestTraceFailures(t *testing.T) {
	for _, tc := range []struct {
		phase, code string
		err         error
	}{
		{"TCP", "TCP_RESET", syscall.ECONNRESET}, {"DNS", "DNS_TIMEOUT", &net.DNSError{IsTimeout: true}}, {"WSS", "WEBSOCKET_FAILURE", errors.New("hello")}, {"TLS", "TLS_TIMEOUT", context.DeadlineExceeded}, {"tool", "TEST_ERROR", errors.New("exec")},
	} {
		var d serviceTrace
		d.failure(tc.phase, tc.err)
		if d.Code != tc.code || strings.Contains(d.Code, "DPI") {
			t.Fatal(d)
		}
	}
}
