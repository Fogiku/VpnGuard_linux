package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func ambiguousDiscovery(c rtcSettings, id string) rtcReport {
	r := rtcTimeout()
	r.ID, r.Scope, r.Code, r.Failed, r.Cause = id, c.scope(), "UDP_DISCOVERY_INVALID", "stability", "UDP_LENGTH"
	r.ConnectedMS, r.Sent, r.Received, r.Packets, r.Malformed = 1400, 2, 1, 2, 1
	r.LastDrop = "private/raw"
	r.LuaCalls, r.Profile = 1, "discord_ip_discovery · fake"
	return r
}

func TestDiscoveryQueueReplay(t *testing.T) {
	m, b, c, now := endpointFixture(t)
	baseline := b.RTCNext
	p := transportReserve
	row := b.add(p, "seed", "fixture", now)
	run := func(task strategyTask, r rtcReport) {
		t.Helper()
		b.startCandidate(task, now)
		b.startTrial(task, now)
		now = now.Add(23 * time.Second)
		profile := zStrategy{Name: task.record.Name, Args: task.record.Args}
		q := qualification{result: r.verdict(), rtc: []rtcReport{r}}
		m.recordQualification(b, task.record, profile, q, screenTargets(fullPlan), now)
		b.finishTrial(task, now, true, isolatedResult{}, q)
		if !b.RTCHold.IsZero() || !b.Pause.IsZero() || !b.RTCNext.Equal(baseline) {
			t.Fatal("blocked queue", b.RTCHold, b.Pause, b.RTCNext)
		}
	}
	failure := rtcTimeout()
	failure.Scope, failure.ID = c.scope(), "initial"
	run(strategyTask{kind: "Проверка", record: row}, failure)
	var first *strategyRecord
	for i := 1; i <= 2; i++ {
		task := m.schedule(b, now)
		if task.record == nil || !strings.HasPrefix(task.record.Name, fmt.Sprintf("RTC U%d T0", i)) {
			t.Fatal("no distinct next attempt", i, task)
		}
		if i == 1 {
			first = task.record
		}
		run(task, ambiguousDiscovery(c, fmt.Sprint(i)))
		if task.record.Result != testUnclear || task.record.Failures != 0 || task.record.RTCVerified || !b.startWithRTC(c, now, p, row) {
			t.Fatal("ambiguous response treated as conclusive")
		}
	}
	if len(b.rtcHistory(c, now)) != 1 || len(m.poolSlots(-1, now)) != 0 {
		t.Fatal("ambiguous feedback counted as verdict")
	}
	if job := m.schedule(b, now); job.record == nil || job.record == first || job.record.Source == "Discord RTC" {
		t.Fatal("did not move to independent profile", job)
	}
	now = now.Add(retryPeriod())
	run(strategyTask{kind: "Перепроверка", record: first}, ambiguousDiscovery(c, "again"))
	if !b.deferDiscovery(first, c, now) || b.deferDiscovery(first, c, now.Add(rtcWindow)) || b.discoveryDelay(c, 2, now).After(now) {
		t.Fatal("cooldown must be scoped and expire")
	}
	advice := b.adviceHistory(c, now)
	data, _ := json.Marshal(advice)
	if len(advice) != 4 || advice[1].Verdict != "unknown" || advice[1].RTC.Repetitions != 3 || strings.Contains(string(data), "private") || strings.Contains(string(data), failure.Host) || strings.Contains(string(data), failure.IP) {
		t.Fatal(string(data))
	}
	tables, _ := json.Marshal(m.rtcTables(now))
	if !strings.Contains(string(tables), "Повторные сбои U1") || !strings.Contains(string(tables), "UDP_LENGTH") {
		t.Fatal("missing analysis")
	}
	journal, _ := json.Marshal(b.journalTable(nil, now))
	if !strings.Contains(string(journal), "Пройдено больше этапов") || strings.Contains(string(journal), "private") {
		t.Fatal(string(journal))
	}
	if b.Used != 3 {
		t.Fatal("rate budget was refunded for real UDP attempts", b.Used)
	}
	b.Epoch++
	if b.deferDiscovery(first, c, now) || len(b.adviceHistory(c, now)) != 0 {
		t.Fatal("stale epoch")
	}
}

func TestDiscoveryUpgradeAndLimits(t *testing.T) {
	m, b, c, now := endpointFixture(t)
	r := ambiguousDiscovery(c, "old")
	r.Cause = ""
	r.LastDrop = ""
	r.Strategy = draftHash(transportReserve.Args)
	row := b.add(transportReserve, "seed", "fixture", now)
	b.begin(row, now)
	m.recordQualification(b, row, transportReserve, qualification{result: testUnclear, rtc: []rtcReport{r}}, screenTargets(fullPlan), now)
	b.Pause = now.Add(time.Minute)
	b.RTCNext = now.Add(10 * time.Minute)
	b.RTCHold = b.RTCNext
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	restored, err := readLedger(b.Scope, now.Add(time.Second))
	if err != nil || !restored.Pause.IsZero() || !restored.RTCHold.IsZero() || restored.RTCNext != b.RTCBase.At.Add(verificationPeriod()) {
		t.Fatal("stale saved pause", err)
	}
	if job := m.schedule(restored, now.Add(time.Second)); job.record == nil || job.record.Args != row.Args {
		t.Fatal("not resumed")
	}
	r.ObservedCode, r.Retry = "DISCORD_RATE_LIMIT", 1200
	restored.keepRTC(r, now)
	restored.restoreParserQueue(c, now)
	if !restored.RateUntil.Equal(now.Add(20*time.Minute)) || restored.rtcTask(c, now, true).kind != "" {
		t.Fatal("limit lost")
	}
}

func TestSearchActivityWindow(t *testing.T) {
	m, b, c, now := endpointFixture(t)
	if (*strategyLedger)(nil).activityTable(now).ID == "" {
		t.Fatal("empty view")
	}
	b.addActivity(trialActivity{ID: "expired", End: now.Add(-26 * time.Hour).UnixMilli()})
	b.addActivity(trialActivity{ID: "older", End: now.Add(-2 * time.Hour).UnixMilli(), MS: 60000, New: true})
	at := now.Add(-5 * time.Minute)
	row := b.add(transportReserve, "seed", "fixture", at)
	for i, kind := range []string{"Проверка", "Перепроверка"} {
		job := strategyTask{kind: kind, record: row}
		b.startCandidate(job, at)
		b.startTrial(job, at)
		at = at.Add(time.Minute)
		r := ambiguousDiscovery(c, "unknown")
		if i == 0 {
			r = rtcReport{Status: testError, Scope: c.scope(), Code: "TEST_ENVIRONMENT_ERROR", ID: "test"}
		}
		q := qualification{result: testUnclear, rtc: []rtcReport{r}}
		m.recordQualification(b, row, transportReserve, q, screenTargets(fullPlan), at)
		b.finishTrial(job, at, true, isolatedResult{}, q)
		if i == 0 {
			at = at.Add(time.Minute)
			b.Pause, b.RTCHold = time.Time{}, time.Time{}
		}
	}
	b.recordWait(at, "fixture")
	b.recordWait(at.Add(time.Second), "fixture")
	rows := b.activityTable(now).Rows
	for i, expected := range []string{"1", "1", "1", "1", "1", "2", "2m0s", "3m0s", "1", "0"} {
		if rows[i][1] != expected {
			t.Fatal(i, rows[i], expected)
		}
	}
	if b.Used != 0 || rows[0][2] != "2" || rows[6][2] != "3m0s" {
		t.Fatal(b.Used, rows)
	}
	b.endWait(now)
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	loaded, err := readLedger(b.Scope, now)
	if err != nil || loaded.activityTable(now).Rows[7][2] != "3m0s" {
		t.Fatal("lost activity", err)
	}
}

func TestDiscoveryAssistantLimitedToDiagnostics(t *testing.T) {
	_, b, c, at := endpointFixture(t)
	b.add(transportReserve, "seed", "fixture", at)
	for i := range 2 {
		r := ambiguousDiscovery(c, fmt.Sprint(i))
		r.Strategy = draftHash(transportReserve.Args)
		b.keepRTC(r, at)
	}
	payload := discoveryPayload("fixture", b.adviceHistory(c, at))
	for _, marker := range []string{"private/raw", "fixture.discord.media", "192.0.2.1", readBot()} {
		if strings.Contains(string(payload), marker) {
			t.Fatal("sensitive evidence")
		}
	}
	if !strings.Contains(string(payload), "UDP_LENGTH") || !strings.Contains(string(payload), "Repetitions") {
		t.Fatal("missing feedback")
	}
	for _, answer := range []string{rtcHypotheses[0], "PASS"} {
		client := &http.Client{Transport: rtcAdviceTransport(func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			raw, _ := json.Marshal(map[string]any{"done": true, "message": map[string]string{"content": fmt.Sprintf(`{"family":%q,"reason":"fixture"}`, answer)}})
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
		})}
		name, err := requestAIChoice(t.Context(), client, beginAI("fixture", "zapret2", "fixture"), rtcHypotheses, payload, "Гипотеза RTC · ")
		if (answer == "PASS" && (name != "" || err == nil)) || (answer != "PASS" && (name != answer || err != nil)) {
			t.Fatal(name, err)
		}
	}
}
