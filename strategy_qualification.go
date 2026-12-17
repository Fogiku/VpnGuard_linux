package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

const fullPlan = screenSites | screenJoint | screenGateway | screenWeb | screenPlayback

func strategyDiagnostic(ctx context.Context, block bool) isolatedResult {
	parent, e := os.Readlink("/proc/self/ns/net")
	mount, f := os.Readlink("/proc/self/ns/mnt")
	exe, g := os.Executable()
	if e != nil || f != nil || g != nil {
		return isolatedResult{Detail: "Не удалось определить окружение"}
	}
	job := map[string]any{"parent": parent, "mnt": mount, "exe": exe, "video": "jNQXAC9IVRw", "blockcheck": block, "baselineCheck": !block}
	if block {
		methods := map[string]string{strings.TrimPrefix(quicStepArgs, "--new --filter-udp=443 "): "quic_initial"}
		for _, method := range tlsOptions {
			methods["--payload=tls_client_hello "+zapretStepArgs[method]] = method
		}
		job["methods"] = methods
	}
	return runIsolatedReserveJobContext(ctx, job, 225*time.Second)
}

type qualification struct {
	rtc            []rtcReport
	rtcVerified    bool
	result, detail string
	samples        []isolatedResult
}

func verdict(r isolatedResult, targets []string) string {
	if !r.Measured || r.Screen == nil || r.Screen.Plan != fullPlan&screenNetwork || r.Screen.Issue != "" {
		return testError
	}
	if _, ok := isolatedSiteCheck(r, targets); !ok {
		return testError
	}
	control := false
	for _, d := range r.Screen.Traces {
		if d.Stage == "control" {
			control = d.Status == testPass
		}
		if d.Status == testError || d.Status == testUnclear || strings.HasPrefix(d.Code, "DNS_") || d.HTTP == 429 || d.HTTP >= 500 {
			return testUnclear
		}
	}
	if !control {
		return testUnclear
	}
	for _, reason := range r.Reasons {
		if strings.Contains(reason, "DNS") || strings.Contains(reason, "HTTP 429") || strings.Contains(reason, "HTTP 5") || strings.Contains(reason, "curl 127") {
			return testUnclear
		}
	}
	if !r.Screen.good() || !r.Passed {
		return testFail
	}
	if r.Stages["control"] == "ok" && r.Stages["dc_gateway"] == "fail" && r.BrowserIssue == "gateway_failed" {
		return testFail
	}
	if r.Stages["control"] != "ok" || r.Stages["yt_playback"] == "" {
		return testError
	}
	if r.Stages["yt_playback"] == "fail" && r.BrowserIssue == "unknown" {
		return testUnclear
	}
	if r.Stages["yt_playback"] == "ok" && (r.PlaybackMS < 90000 || r.MediaBytes <= 0) {
		return testUnclear
	}
	if !newScreenReport(zStrategy{}, "", fullPlan, r, targets).good() {
		return testFail
	}
	return testPass
}

type fullProbe func(context.Context, string, []string, string, string, screenPlan) isolatedResult

func qualifyProfile(ctx context.Context, p zStrategy, ref string, targets []string, video string, probe fullProbe) qualification {
	var q qualification
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return qualification{result: testUnclear, detail: "Проверка отменена"}
		}
		r := probe(ctx, p.Args, targets, video, "", fullPlan)
		q.samples = append(q.samples, r)
		q.result = verdict(r, targets)
		report := newScreenReport(p, "", fullPlan, r, targets)
		// Keep evidence in the round that produced it. The two samples
		// are independent, including when Chromium exits without a report.
		line := fmt.Sprintf("Проверка %d/2 · %s · %s", attempt+1, q.result, report.Detail)
		if attempt == 0 {
			q.detail = line
		} else {
			q.detail += " | " + line
		}
		if q.result != testPass {
			if q.result == testFail && ref != "" && ref != p.Args {
				// A reference cannot lend its success to a candidate. Only use it to
				// distinguish a profile-specific failure from an unavailable service.
				other := probe(ctx, ref, targets, video, "", fullPlan)
				if verdict(other, targets) != testPass {
					q.result = testUnclear
					q.detail += " · контрольная стратегия также не подтверждена"
				}
			}
			break
		}
	}
	return q
}
func (b *strategyLedger) suggested() []zStrategy {
	var list []zStrategy
	for _, v := range tlsOptions {
		has := func(host, method string) bool {
			for key, methods := range b.Suggestions {
				if strings.HasPrefix(key, host+" ") {
					for _, m := range methods {
						if m == method {
							return true
						}
					}
				}
			}
			return false
		}
		yt, dc := has("www.youtube.com", v), has("discord.com", v)
		if yt {
			for _, d := range tlsOptions {
				if has("discord.com", d) {
					list = append(list, (jointMethods{v, v, d}).profile())
				}
			}
		}
		if yt || dc {
			steps := []string{v}
			if has("www.youtube.com", "quic_initial") || has("discord.com", "quic_initial") {
				steps = append(steps, "quic_initial")
			}
			if args, e := compileDraftSteps(steps); e == nil {
				list = append(list, zStrategy{Name: "blockcheck2 · " + strings.Join(steps, " + "), Args: args})
			}
		}
	}
	return list
}

func (r isolatedResult) qualificationTraces(targets []string, at time.Time) []serviceTrace {
	var traces []serviceTrace
	if r.Screen != nil {
		traces = append(traces, r.Screen.Traces...)
	}
	for i, ok := range r.Outcomes {
		if i >= len(targets) {
			break
		}
		stage := siteStage(targets[i])
		status, code := testPass, ""
		if !ok {
			status, code = testFail, "HTTP_ERROR"
			if stage == "yt_cdn" {
				code = "CDN_FAILURE"
			}
			if i < len(r.Reasons) {
				for _, pair := range [][2]string{{"DNS", "DNS_FAILURE"}, {"Тайм-аут", "HTTP_TIMEOUT"}, {"TLS-рукопожатия", "TLS_ALERT"}, {"не проверено", "TEST_ERROR"}} {
					if strings.Contains(r.Reasons[i], pair[0]) {
						code = pair[1]
						if code == "TEST_ERROR" {
							status = testUnclear
						}
						if code == "HTTP_TIMEOUT" {
							status = testTimeout
						}
						break
					}
				}
			}
		}
		traces = append(traces, serviceTrace{At: at, Stage: stage, Host: reportTarget(targets[i], i), Status: status, Code: code, Protocol: "curl"})
	}
	status, code := testSkipped, ""
	switch r.Stages["yt_playback"] {
	case "ok":
		status = testPass
	case "fail":
		status, code = testFail, "PLAYBACK_FAILURE"
		if r.BrowserIssue == "short_watchtime" {
			code = "PLAYBACK_STALL"
		} else if r.BrowserIssue == "unknown" {
			status = testUnclear
		}
	default:
		if r.Passed && r.Screen != nil && r.Screen.good() && r.BrowserIssue != "gateway_failed" {
			status, code = testError, "TEST_ERROR"
		}
	}
	return append(traces, serviceTrace{At: at, Stage: "yt_playback", Status: status, Code: code, Protocol: "Chromium", Bytes: r.MediaBytes, DurationMs: r.PlaybackMS})
}
