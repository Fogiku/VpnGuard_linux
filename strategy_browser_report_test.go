package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Replay a confirmed 128.358s first round followed by a missing worker
// report. The later round must neither inherit proof nor erase its source.
func TestBrowserRoundsStaySeparate(t *testing.T) {
	m, b, now := readySearch(t)
	p := transportReserve
	targets := screenTargets(fullPlan)
	row := b.add(p, "seed", "fixture", now)
	job := strategyTask{kind: "Проверка", record: row}
	b.startCandidate(job, now)
	b.startTrial(job, now)
	first, second := completedSample(), completedSample()
	first.PlaybackMS, first.MediaBytes = 128358, 14965485
	first.BrowserDetail = "Chromium · просмотр с начала 128.358 с при пороге 90 с, CDN 14965485 Б"
	second.Stages = nil
	second.PlaybackMS, second.MediaBytes = 0, 0
	second.BrowserIssue = "PROBE_EMPTY"
	second.BrowserDetail = "Программа проверки не вернула отчёт · PROBE_EMPTY · код выхода 1"
	calls := 0
	q := qualifyProfile(t.Context(), p, "", targets, "", func(context.Context, string, []string, string, string, screenPlan) isolatedResult {
		calls++
		if calls == 1 {
			return first
		}
		return second
	})
	at := now.Add(4 * time.Minute)
	m.recordQualification(b, row, p, q, targets, at)
	b.finishTrial(job, at, true, isolatedResult{}, q)
	if calls != 2 || q.result != testError || row.Result != testError || row.Web || row.Failures != 0 || len(m.poolSlots(-1, at)) != 0 || b.Used != 0 {
		t.Fatal("unconfirmed second run", calls, q.result, row.Status, row.Web, b.Used)
	}
	for _, detail := range []string{q.detail, m.poolLastTrial, row.Detail} {
		parts := strings.Split(detail, " | ")
		if len(parts) != 2 || !strings.Contains(parts[0], "Проверка 1/2 · PASS") || !strings.Contains(parts[1], "Проверка 2/2 · ERROR") ||
			!strings.Contains(parts[0], first.BrowserDetail) || strings.Contains(parts[1], "128.358") ||
			strings.Contains(parts[0], "PROBE_EMPTY") || strings.Count(detail, "PROBE_EMPTY") != 1 || strings.Contains(detail, "Xvfb") {
			t.Fatal(detail)
		}
	}
	if !strings.Contains(b.Journal[len(b.Journal)-1].Detail, "Проверка 2/2 · "+second.BrowserDetail) {
		t.Fatal(b.Journal)
	}
	traces := second.qualificationTraces(targets, at)
	if last := traces[len(traces)-1]; last.Stage != "yt_playback" || last.Status != testError || last.Bytes != 0 || last.DurationMs != 0 {
		t.Fatal(last)
	}
}
