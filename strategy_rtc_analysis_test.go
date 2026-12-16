package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type scriptedRTC struct {
	calls int
	probe func(zStrategy) rtcReport
}

func (*scriptedRTC) validate() error { return nil }
func (s *scriptedRTC) run(_ context.Context, p zStrategy, _ bool) rtcReport {
	s.calls++
	return s.probe(p)
}
func rtcTimeout() rtcReport {
	return rtcReport{Status: testFail, Code: "UDP_DISCOVERY_TIMEOUT", Failed: "udp_discovery", Host: "fixture.discord.media", IP: "192.0.2.1", Port: 50001, Queue: "VERIFIED", Profile: "NO_UDP_PROFILE", Sent: 1, Packets: 1}
}
func rtcScenario(t *testing.T, optimized bool) (int, int) {
	t.Helper()
	setup(t)
	z := &zapret2{strat: builtinZapretStrategies()}
	c := rtcFixture(t, z)
	z.controller.checkRTC = false
	now := time.Now().UTC()
	book, _ := readLedger(z.mediaNetwork(), now)
	z.controller.book = book
	book.Signature = "ready"
	book.NextBaseline = now.Add(time.Hour)
	book.RTCBase = rtcReport{Scope: c.scope()}
	book.RTCNext = book.NextBaseline
	book.add(transportReserve, "seed", "fixture", now)
	fake := &scriptedRTC{probe: func(p zStrategy) rtcReport {
		v, _ := parseRTC(p.Args)
		r := rtcTimeout()
		if v.udp == 2 {
			r = rtcPass(c, "")
		}
		if v.udp > 0 {
			r.LuaCalls = 1
			r.Profile = "discord_ip_discovery · fake"
		}
		return r
	}}
	targets := screenTargets(fullPlan)
	runs := 0
	parent := ""
	for i := 0; i < 3; i++ {
		task := z.schedule(book, now)
		r := task.record
		if r == nil {
			t.Fatal("wanted a trial before general discovery", task)
		}
		p := zStrategy{Name: r.Name, Args: r.Args}
		v, _ := parseRTC(p.Args)
		if v.base != transportReserve.Args || v.udp != i || v.tls != 0 || r.Parent != parent {
			t.Fatal(i, r.Name, r.Parent)
		}
		parent = draftHash(p.Args)[:12]
		first := optimized && book.rtcHistory(c, now).first(p, r)
		book.begin(r, now)
		q := c.evaluate(t.Context(), p, first, false, fake, func() qualification {
			return qualifyProfile(t.Context(), p, "", targets, "", func(context.Context, string, []string, string, string, screenPlan) isolatedResult {
				runs++
				return completedSample()
			})
		}, func(string) {})
		now = now.Add(time.Minute)
		z.recordQualification(book, r, p, q, targets, now)
		if i < 2 {
			if r.Status != rejectedState || r.RTCVerified || len(z.poolSlots(0, now)) != 0 {
				t.Fatal("false admission")
			}
			if first && (r.Web || len(q.samples) != 0 || len(q.rtc) != 1) {
				t.Fatal("early failure credited with playback")
			}
		} else if r.Status != reserveState || !r.RTCVerified || !r.Web || len(z.poolSlots(0, now)) != 1 || len(q.rtc) != 2 || len(q.samples) != 2 {
			t.Fatal("missing proof or changed repetitions", r.Status, r.Detail)
		}
		now = now.Add(time.Minute)
	}
	h := slices.DeleteFunc(readSearchHistory(book.Scope, now), func(o searchObservation) bool { return o.Source != "reserve" })
	if len(h) != 3 || h[1].RTC == nil || h[1].RTC.Failures != 2 || h[1].Checks["dc_rtc"] != "fail" || h[2].Verdict != "pass" || h[2].Checks["dc_rtc"] != "ok" {
		t.Fatalf("invalid evidence in %d reserve records", len(h))
	}
	if optimized && (h[1].Checks["yt_playback"] != "" || h[1].RTC.WebRuns != 0 || h[1].Verdict == "pass") {
		t.Fatal("fictitious web result")
	}
	if optimized {
		views := z.rtcTables(now)
		raw, _ := json.Marshal(views)
		if !strings.Contains(string(raw), "UDP_DISCOVERY_TIMEOUT") || !strings.Contains(string(raw), "повторов 2") || !strings.Contains(string(raw), "Пропущено запусков") {
			t.Fatal("decision missing")
		}
	}
	return runs, fake.calls
}
func TestRTCEarlyQualificationReplay(t *testing.T) {
	base, sessions := rtcScenario(t, false)
	optimized, after := rtcScenario(t, true)
	if base != 6 || optimized != 4 || sessions != 4 || after != sessions {
		t.Fatal(base, optimized, sessions, after)
	}
	t.Logf("Scripted trials: playback attempts %d -> %d, voice sessions %d -> %d, avoided playback target %ds", base, optimized, sessions, after, 90*(base-optimized))
}

func TestRTCNoMisattribution(t *testing.T) {
	setup(t)
	z := &zapret2{}
	c := rtcFixture(t, z)
	for _, tc := range []struct{ code, cause, want string }{
		{"RTC_UNSTABLE", "VOICE_HEARTBEAT", ""}, {"RTC_UNSTABLE", "UDP_MAPPING_CHANGED", ""},
		{"RTC_UNSTABLE", "UDP_RECHECK_TIMEOUT", "UDP"}, {"RTC_UNSTABLE", "", ""},
		{"VOICE_TLS_FAILURE", "", "Voice Gateway"}, {"VOICE_WS_FAILURE", "", "Voice Gateway"},
		{"BOT_PERMISSION_ERROR", "", ""}, {"DISCORD_RATE_LIMIT", "", ""}, {"PROFILE_NOT_MATCHED", "", ""},
	} {
		r := rtcTimeout()
		r.Code, r.Cause = tc.code, tc.cause
		if r.component() != tc.want {
			t.Fatal(tc, r.component())
		}
	}
	r := rtcTimeout()
	r.Sent = 0
	if r.component() != "" || r.verdict() != testUnclear {
		t.Fatal("no Discovery request observed")
	}
	r = rtcTimeout()
	r.Queue = "NFQUEUE_NOT_MATCHED"
	if r.component() != "" || r.verdict() != testUnclear {
		t.Fatal("unobserved packet blamed on strategy")
	}
	r = rtcTimeout()
	r.Code = "VOICE_TLS_FAILURE"
	r.TLSFailure = "certificate"
	if r.component() != "" {
		t.Fatal("certificate failure")
	}
	sample := completedSample()
	sample.PlaybackMS = 89999
	if verdict(sample, screenTargets(fullPlan)) == testPass {
		t.Fatal("short playback admitted")
	}
	sample.PlaybackMS = 90001
	sample.MediaBytes = 0
	if verdict(sample, screenTargets(fullPlan)) == testPass {
		t.Fatal("missing media evidence")
	}
	variant := rtcVariant{base: transportReserve.Args, udp: 1}.profile()
	report := rtcPass(c, "1")
	report.Profile = "discord_ip_discovery · fake"
	if report.validFor(c, variant) {
		t.Fatal("unobserved Lua invocation")
	}
	report.LuaCalls = 1
	if !report.validFor(c, variant) {
		t.Fatal("observed Lua invocation rejected")
	}
	report.Packets = 1
	if report.validFor(c, variant) {
		t.Fatal("missing queue coverage")
	}
}

func TestRTCFilteringAndAI(t *testing.T) {
	setup(t)
	z := &zapret2{}
	c := rtcFixture(t, z)
	now := time.Now().UTC()
	b, _ := readLedger(z.mediaNetwork(), now)
	add := func(p zStrategy, r rtcReport) {
		r.ID = fmt.Sprintf("run%d", len(b.RTC))
		r.Scope = c.scope()
		r.Strategy = draftHash(p.Args)
		if v, ok := parseRTC(p.Args); ok && v.udp > 0 {
			r.Profile, r.LuaCalls = "discord_ip_discovery · fake", 1
		}
		row := b.add(p, "seed", "fixture", now)
		row.RTCID = r.ID
		row.Status = rejectedState
		b.keepRTC(r, now)
	}
	for _, p := range builtinZapretStrategies()[:2] {
		add(rtcVariant{base: p.Args, udp: 1}.profile(), rtcTimeout())
	}
	add(transportReserve, rtcTimeout())
	opts := b.rtcOptions(c, now)
	if len(opts) != 1 || !strings.Contains(opts[0].reason, "повторов 2") {
		t.Fatal("did not skip repeated failures", opts)
	}
	b.RTC[0].Port++
	opts = b.rtcOptions(c, now)
	if len(opts) != 2 || opts[0].rank <= opts[1].rank {
		t.Fatal("different endpoint suppressed", opts)
	}
	gatewayConfig.values["zapret.aiModel"] = "test:local"
	a := rtcAdvice{run: opts[0].run, model: rtcAdvisor(), name: opts[1].profile.Name}
	if a.pick(opts) != opts[0] {
		t.Fatal("AI overrode measured rank")
	}
	opts[1].rank = opts[0].rank
	if got := a.pick(opts); got.profile.Name != a.name || !strings.Contains(got.reason, "Ollama") {
		t.Fatal(got)
	}
	a.run = "stale"
	if a.pick(opts) != opts[0] {
		t.Fatal("stale suggestion")
	}
	gatewayConfig.values["zapret.aiModel"] = "test:cloud"
	if rtcAdvisor() != "" {
		t.Fatal("cloud model selected")
	}
	if len(b.rtcOptions(c, now.Add(rtcWindow+time.Second))) != 0 {
		t.Fatal("expired evidence")
	}
	b.Epoch++
	if len(b.rtcOptions(c, now)) != 0 {
		t.Fatal("tool change")
	}
	r := rtcTimeout()
	r.Failed, r.Cause, r.Profile, r.Queue = "sensitive", "sensitive", "sensitive", "sensitive"
	raw, _ := json.Marshal(r.evidence(rtcVariant{}, 0, 2))
	for _, key := range []string{"sensitive", r.Host, r.IP, "50001", "Token", "Guild", "Channel"} {
		if strings.Contains(string(raw), key) {
			t.Fatal("model received private fields", key)
		}
	}
}

func TestRTCErrorAndCancellationDoNotGrantProof(t *testing.T) {
	setup(t)
	c := rtcFixture(t, &zapret2{})
	fake := &scriptedRTC{probe: func(p zStrategy) rtcReport { return rtcReport{Status: testFail, Code: "BOT_AUTH_FAILED"} }}
	web := func() qualification { t.Fatal("unnecessary playback"); return qualification{} }
	ctx, cancel := context.WithCancel(t.Context())
	q := c.evaluate(ctx, transportReserve, true, false, fake, web, func(string) {})
	if q.result != testUnclear || q.rtcVerified {
		t.Fatal("auth failure")
	}
	cancel()
	q = c.evaluate(ctx, transportReserve, true, false, fake, web, func(string) {})
	if q.result != testUnclear || fake.calls != 1 {
		t.Fatal("cancel")
	}
	c.Required = false
	q = c.evaluate(t.Context(), transportReserve, true, false, fake, func() qualification { return qualification{result: testPass} }, func(string) {})
	c.admit(transportReserve, &q)
	if q.result != testPass || q.rtcVerified {
		t.Fatal("optional RTC")
	}
}

func TestRTCOptionalRefusalRecordedSeparately(t *testing.T) {
	setup(t)
	z := &zapret2{}
	c := rtcFixture(t, z)
	c.Required = false
	raw, _ := json.Marshal(c)
	gatewayConfig.values[rtcKey] = string(raw)
	now := time.Now().UTC()
	b, _ := readLedger(z.mediaNetwork(), now)
	p := transportReserve
	r := b.add(p, "seed", "fixture", now)
	b.begin(r, now)
	failure := rtcTimeout()
	failure.ID, failure.Scope = "failed", c.scope()
	z.recordQualification(b, r, p, qualification{result: testPass, samples: []isolatedResult{completedSample(), completedSample()}, rtc: []rtcReport{failure}}, screenTargets(fullPlan), now)
	var memory strategyExperience
	if !loadJSON(experienceFile, &memory) || len(memory.Trials) == 0 || r.Result != testPass || r.RTCVerified || !r.Web {
		t.Fatal("optional measurement changed web qualification")
	}
	last := memory.Trials[len(memory.Trials)-1]
	if last.Test != "reserve_rtc" || last.Passed != 0 || last.Focus != "rtc" || last.Detail != testFail {
		t.Fatal("optional RTC failure incorrectly learned", last)
	}
}

type rtcAdviceTransport func(*http.Request) (*http.Response, error)

func (f rtcAdviceTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestRTCShortlistExchange(t *testing.T) {
	setup(t)
	r := rtcTimeout()
	names := []string{"first", "second"}
	history := []searchObservation{{RTC: r.evidence(rtcVariant{}, 0, 2)}}
	payload := shortlistPayload("fixture", names, nil, history, map[string]string{"first": "choice A", "second": "choice B"})
	for _, reply := range []string{"second", "unlisted"} {
		client := &http.Client{Transport: rtcAdviceTransport(func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			data, err := io.ReadAll(req.Body)
			body := string(data)
			if err != nil || req.URL.String() != "http://127.0.0.1:11434/api/chat" || !strings.Contains(body, "UDP_DISCOVERY_TIMEOUT") || !strings.Contains(body, "udp_discovery") || !strings.Contains(body, "choice B") || strings.Contains(body, r.Host) || strings.Contains(body, r.IP) {
				t.Fatal("missing or unsafe evidence")
			}
			answer, _ := json.Marshal(map[string]string{"family": reply})
			raw, _ := json.Marshal(map[string]any{"done": true, "message": map[string]string{"content": string(answer)}})
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
		})}
		name, err := requestShortlist(t.Context(), client, beginAI("fixture", "zapret2", "fixture"), names, payload)
		if (reply == "second" && (err != nil || name != reply)) || (reply == "unlisted" && (err == nil || name != "")) {
			t.Fatal("invalid shortlist validation", name, err)
		}
	}
}
