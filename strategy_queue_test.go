package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func readySearch(t *testing.T) (*zapret2, *strategyLedger, time.Time) {
	t.Helper()
	setup(t)
	m := &zapret2{strat: builtinZapretStrategies()}
	now := time.Now().UTC()
	b, err := readLedger(m.mediaNetwork(), now)
	if err != nil {
		t.Fatal(err)
	}
	m.controller.book = b
	b.Signature = "ready"
	b.NextDiscovery, b.NextBaseline = now.Add(time.Hour), now.Add(time.Hour)
	b.Reset = now.Add(time.Hour)
	return m, b, now
}

func TestQueueRotationAndExhaustion(t *testing.T) {
	m, b, now := readySearch(t)
	for _, p := range builtinZapretStrategies() {
		r := b.add(p, "Сохранённая", "", now)
		r.Status = retryState
	}
	for i := range 6 {
		task := m.schedule(b, now)
		if task.record == nil || (task.kind == "Перепроверка") != (i%2 == 0) {
			t.Fatalf("step %d: %s", i, task.kind)
		}
		b.startCandidate(task, now)
		b.finish(task.record, testFail, "fixture", now)
	}
	if b.Used != 3 {
		t.Fatal(b.Used)
	}
	// Simulate completed profiles, no packets or external tools.
	for _, p := range searchCatalog(m.strat) {
		r := b.add(p, "seed", "", now)
		r.Status = rejectedState
	}
	for args, name := range jointNames {
		p := zStrategy{Name: name, Args: args}
		b.add(p, "seed", "", now).Status = rejectedState
	}
	if job := m.schedule(b, now); job.record != nil || !strings.Contains(job.why, "Нет новых") {
		t.Fatal(job)
	}
}

func TestQueueDistinctTrials(t *testing.T) {
	m, b, now := readySearch(t)
	distinct := map[string]bool{}
	joint := 0
	for i := range 120 {
		task := m.schedule(b, now)
		r := task.record
		if r == nil || task.kind != "Проверка" || distinct[r.Args] || !eligiblePoolArgs(r.Args) {
			t.Fatalf("step %d: %s %s", i, task.kind, task.why)
		}
		if _, ok := jointNames[r.Args]; ok {
			joint++
		}
		distinct[r.Args] = true
		b.startCandidate(task, now)
		b.startTrial(task, now)
		b.finish(r, testFail, "fixture", now)
		b.finishTrial(task, now.Add(time.Second), true, isolatedResult{}, qualification{})
		now = now.Add(2 * time.Second)
	}
	if joint == 0 || b.Used != 120 || m.schedule(b, now).record != nil {
		t.Fatal(joint, b.Used)
	}
	if len(b.candidateTable().Rows) != 50 {
		t.Fatal("missing automatic candidates")
	}
	t.Logf("Offline scheduler: %d distinct profiles, %d joint, no duplicate; hourly limit respected", len(distinct), joint)
}

func TestQueueJournalRecovery(t *testing.T) {
	m, b, now := readySearch(t)
	for i := range 167 {
		if !b.recordWait(now, fmt.Sprint(i)) || b.recordWait(now.Add(time.Second), fmt.Sprint(i)) {
			t.Fatal("duplicate wait")
		}
	}
	p := transportReserve
	r := b.add(p, "seed", "", now)
	task := strategyTask{kind: "Проверка", record: r}
	b.startCandidate(task, now)
	b.startTrial(task, now)
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	restored, err := readLedger(b.Scope, now)
	if err != nil || len(restored.Journal) != strategyJournalLimit || restored.Journal[strategyJournalLimit-1].Outcome != testSkipped {
		t.Fatal("interrupted trial not recovered", err)
	}
	q := qualification{result: testFail, detail: "secret/private", rtc: []rtcReport{rtcTimeout()}}
	m.recordQualification(b, r, p, q, screenTargets(fullPlan), now)
	b.finishTrial(task, now.Add(2400*time.Millisecond), true, isolatedResult{}, q)
	rows := b.journalTable(nil, now).Rows
	raw, _ := json.Marshal(rows)
	if rows[0][2] != draftHash(p.Args)[:12] || rows[0][4] != "2.4s" || rows[0][5] != testFail || !strings.Contains(rows[0][6], "UDP_DISCOVERY_TIMEOUT") || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), q.rtc[0].Host) {
		t.Fatal(rows[0])
	}
}

func TestBrowserGatewayFailureWithoutPlayback(t *testing.T) {
	setup(t)
	r := completedSample()
	delete(r.Stages, "yt_playback")
	r.Stages["dc_gateway"] = "fail"
	r.BrowserIssue = "gateway_failed"
	targets := screenTargets(fullPlan)
	if verdict(r, targets) != testFail {
		t.Fatal("gateway failure lost")
	}
	o := observeSearch(transportReserve, "joint", fullPlan, r, targets, "", time.Now())
	if o.Focus != "discord" || o.Checks["yt_playback"] != "" || o.Verdict == "pass" {
		t.Fatal(o)
	}
	r.BrowserIssue = ""
	if verdict(r, targets) != testError {
		t.Fatal("missing evidence")
	}
	r = completedSample()
	r.PlaybackMS = 89999
	if newScreenReport(transportReserve, "", fullPlan, r, targets).good() {
		t.Fatal("short playback cached")
	}
}

func TestQueueAdviceAndRateLimit(t *testing.T) {
	m, b, now := readySearch(t)
	c := rtcFixture(t, m)
	m.controller.checkRTC = false
	b.RTCBase.Scope, b.RTCNext = c.scope(), now.Add(time.Hour)
	r := b.add(transportReserve, "seed", "", now)
	r.RTCID, r.Status = "run", rejectedState
	f := rtcTimeout()
	f.ID, f.Scope, f.Strategy = r.RTCID, c.scope(), draftHash(r.Args)
	b.keepRTC(f, now)
	m.controller.awaitingAdvice = f.ID
	if next := m.schedule(b, now); next.record != nil || !strings.Contains(next.why, "Ollama") {
		t.Fatal(next)
	}
	m.controller.awaitingAdvice = ""
	if next := m.schedule(b, now); next.record == nil || next.record.Source != "Discord RTC" {
		t.Fatal(next)
	}
	b.keepRTC(rtcReport{Code: "NFQUEUE_NOT_MATCHED", ObservedCode: "DISCORD_RATE_LIMIT", Retry: 900}, now)
	if m.schedule(b, now).record != nil || !b.RateUntil.Equal(now.Add(15*time.Minute)) {
		t.Fatal("lost rate limit")
	}
}

func TestQueueProgress(t *testing.T) {
	m := &zapret2{}
	m.setProgress("reserve", "Проверка текущего кандидата", 0, 0)
	if got := m.progressSnapshot(); len(got) != 1 || got[0].Label == "" {
		t.Fatal(got)
	}
	m.setProgress("reserve", "", 0, 0)
	if len(m.progressSnapshot()) != 0 {
		t.Fatal("stale progress")
	}
}
