package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func endpointFixture(t *testing.T) (*zapret2, *strategyLedger, rtcSettings, time.Time) {
	t.Helper()
	m, b, now := readySearch(t)
	c := rtcFixture(t, m)
	m.controller.checkRTC = false
	b.keepRTC(rtcReport{ID: "base", Kind: "baseline", Scope: c.scope(), Status: testFail, Code: "GATEWAY_TIMEOUT", Failed: "bot_api", TotalMS: 12095}, now.Add(-6*time.Minute))
	return m, b, c, now
}

func rejectedEndpoint(c rtcSettings) rtcReport {
	return rtcReport{ID: "candidate", Scope: c.scope(), Status: testFail, Code: "VOICE_SERVER_INVALID", Cause: "ENDPOINT_PATH", Failed: "voice_server", Queue: "N/A", Profile: "N/A", TotalMS: 1626}
}

func TestEndpointRefusalDoesNotRearmBaseline(t *testing.T) {
	m, b, c, now := endpointFixture(t)
	nextBaseline := b.RTCNext
	p := transportReserve
	row := b.add(p, "seed", "fixture", now)
	task := strategyTask{kind: "Проверка", record: row}
	b.startCandidate(task, now)
	b.startTrial(task, now)
	targets := screenTargets(fullPlan)
	q := qualification{result: testPass, samples: []isolatedResult{completedSample(), completedSample()}, rtc: []rtcReport{rejectedEndpoint(c)}}
	m.recordQualification(b, row, p, q, targets, now)
	b.finishTrial(task, now, true, isolatedResult{}, q)
	if !b.RTCHold.IsZero() || !b.Pause.IsZero() || b.RTCNext != nextBaseline || row.Result != testUnclear || row.Failures != 0 || row.RTCVerified || len(m.poolSlots(-1, now)) != 0 || !row.Next.After(now) {
		t.Fatal("invalid address triggered global delay, failed or passed profile", b.RTCHold, b.Pause, row.Result)
	}
	for i := range 3 {
		task = m.schedule(b, now)
		if task.kind != "Проверка" || task.record == nil || task.record == row {
			t.Fatal("blocked or repeated", i, task.kind, task.why)
		}
		trial := zStrategy{Name: task.record.Name, Args: task.record.Args}
		if !b.startWithRTC(c, now, trial, task.record) {
			t.Fatal("unnecessary playback")
		}
		b.startCandidate(task, now)
		plugin := &scriptedRTC{probe: func(zStrategy) rtcReport { return rejectedEndpoint(c) }}
		q = c.evaluate(t.Context(), trial, true, false, plugin, func() qualification { t.Fatal("web after early failure"); return qualification{} }, func(string) {})
		now = now.Add(8 * time.Second)
		m.recordQualification(b, task.record, trial, q, targets, now)
		if b.RTCNext != nextBaseline || !b.RTCHold.IsZero() || !b.Pause.IsZero() || plugin.calls != 1 || task.record.Failures != 0 {
			t.Fatal("global hold after early refusal", i)
		}
	}
	journal, _ := json.Marshal(b.journalTable(nil, now))
	if !strings.Contains(string(journal), "voice_server VOICE_SERVER_INVALID ENDPOINT_PATH") {
		t.Fatal("reason not in journal")
	}
	if b.rtcTask(c, now.Add(retryPeriod()), false).kind != "" || b.rtcTask(c, now, true).kind != rtcBaseline {
		t.Fatal("incorrect baseline schedule")
	}
	t.Log("GATEWAY_TIMEOUT / bot_api -> VOICE_SERVER_INVALID / voice_server: three distinct next profiles, no baseline loop or reserve admission")
}

func TestEndpointUpgradeAndResume(t *testing.T) {
	m, b, c, now := endpointFixture(t)
	p := transportReserve
	row := b.add(p, "seed", "fixture", now)
	b.begin(row, now)
	r := rejectedEndpoint(c)
	r.Cause = "" // old report
	m.recordQualification(b, row, p, qualification{result: testPass, samples: []isolatedResult{completedSample(), completedSample()}, rtc: []rtcReport{r}}, screenTargets(fullPlan), now)
	b.RTCHold = now.Add(10 * time.Minute)
	b.RTCNext = b.RTCHold
	b.Pause = now.Add(time.Minute)
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	loaded, err := readLedger(b.Scope, now)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.RTCHold.IsZero() || !loaded.Pause.IsZero() || !loaded.RTCNext.Equal(loaded.RTCBase.At.Add(verificationPeriod())) {
		t.Fatal("stale 1.9.170 hold")
	}
	task := m.schedule(loaded, now)
	if task.record == nil || task.kind != "Перепроверка" || task.record.Args != p.Args || !loaded.startWithRTC(c, now, p, task.record) {
		t.Fatal("no immediate recheck", task.kind)
	}
	loaded.startCandidate(task, now)
	plugin := &scriptedRTC{probe: func(zStrategy) rtcReport { return rtcPass(c, "") }}
	q := c.evaluate(t.Context(), p, true, false, plugin, func() qualification {
		return qualification{result: testPass, samples: []isolatedResult{completedSample(), completedSample()}}
	}, func(string) {})
	m.recordQualification(loaded, task.record, p, q, screenTargets(fullPlan), now.Add(time.Minute))
	if !task.record.RTCVerified || plugin.calls != c.Count || task.record.Status != reserveState {
		t.Fatal("full proof not accepted after recovery")
	}
	if err := loaded.save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := readLedger(b.Scope, now.Add(time.Minute))
	if err != nil || len(reloaded.Journal) != len(loaded.Journal) {
		t.Fatal("migration repeated", err)
	}
}

func TestEndpointBackoffsPreserved(t *testing.T) {
	_, b, c, now := endpointFixture(t)
	r := rejectedEndpoint(c)
	r.ObservedCode = "DISCORD_RATE_LIMIT"
	r.Retry = 1200
	b.keepRTC(r, now)
	b.restoreEndpointQueue(c, now)
	if !b.RateUntil.Equal(now.Add(20*time.Minute)) || b.rtcTask(c, now, true).kind != "" {
		t.Fatal("Discord cooldown bypassed")
	}
	now = b.RateUntil
	b.keepRTC(rtcReport{Kind: "baseline", Scope: c.scope(), Code: "BOT_PERMISSION_ERROR", Failed: "permissions", Status: testFail}, now)
	b.restoreEndpointQueue(c, now)
	task := b.rtcTask(c, now, false)
	if !strings.Contains(task.why, "BOT_PERMISSION_ERROR") || !b.RTCHold.Equal(now.Add(6*time.Hour)) {
		t.Fatal("configuration hold", task.why)
	}
	b.keepRTC(rtcReport{Kind: "baseline", Scope: c.scope(), Code: "DISCORD_SERVICE_ERROR", Failed: "bot_api", Status: testFail}, now)
	if !strings.Contains(b.rtcTask(c, now, false).why, "bot_api DISCORD_SERVICE_ERROR") {
		t.Fatal("unknown hold reason")
	}
}
