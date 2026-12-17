package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A full session can be moved ahead of Chromium. It is never counted
// twice and its success alone cannot qualify a candidate.
func (c rtcSettings) session(ctx context.Context, p zStrategy, plugin strategyTestPlugin) rtcReport {
	r := plugin.run(ctx, p, false)
	r.ID, r.At, r.Scope = rand.Text(), time.Now().UTC(), c.scope()
	if r.component() == "UDP" && strings.Contains(p.Args, "--payload=discord_ip_discovery") && (r.LuaCalls <= 0 || r.Profile != "discord_ip_discovery · fake") {
		r.Status, r.ObservedCode, r.Code = testError, r.Code, "PROFILE_NOT_MATCHED"
	}
	if r.Status == testPass && !r.validFor(c, p) {
		r.Status, r.Code = testError, "INCOMPLETE_REPORT"
	}
	return r
}

func (r rtcReport) validFor(c rtcSettings, p zStrategy) bool {
	if r.Scope != c.scope() || !r.complete(c.Stability, false) {
		return false
	}
	if strings.Contains(p.Args, "--payload=discord_ip_discovery") {
		return r.Profile == "discord_ip_discovery · fake" && r.LuaCalls > 0
	}
	return true
}

func (c rtcSettings) evaluate(ctx context.Context, p zStrategy, first, held bool, plugin strategyTestPlugin, web func() qualification, progress func(string)) qualification {
	var early *rtcReport
	if c.mandatory() {
		if held || plugin.validate() != nil || ctx.Err() != nil {
			return qualification{result: testUnclear, detail: "Проверка RTC отложена"}
		}
		if first {
			progress("Сначала Discord RTC")
			r := c.session(ctx, p, plugin)
			r.Early = true
			if ctx.Err() != nil {
				return qualification{result: testUnclear, detail: "Проверка отменена"}
			}
			if r.verdict() != testPass {
				return qualification{result: r.verdict(), detail: "RTC · " + r.diagnosis() + " · обе проверки Chromium пропущены", rtc: []rtcReport{r}}
			}
			early = &r
		}
	}
	q := web()
	if early != nil {
		q.rtc = append(q.rtc, *early)
	}
	if c.Enabled && !held && q.result == testPass && len(q.rtc) < c.Count {
		progress("Discord RTC")
		c.qualify(ctx, p, &q, plugin)
	}
	return q
}

func (r rtcReport) diagnosis() string {
	s := r.Code
	if r.Cause != "" {
		s += " · " + r.Cause
	}
	if r.ObservedCode != "" {
		s += " · исходная ошибка " + r.ObservedCode
	}
	return s
}

// Only assign a transport when the observed failure points to that transport.
// A missing heartbeat or a change of NAT mapping doesn't implicate Discovery.
func (r rtcReport) component() string {
	if r.verdict() != testFail {
		return ""
	}
	switch r.Code {
	case "UDP_DISCOVERY_TIMEOUT", "UDP_ICMP_ERROR":
		return "UDP"
	case "RTC_UNSTABLE":
		if r.Cause == "UDP_RECHECK_TIMEOUT" && r.Sent > r.Received {
			return "UDP"
		}
	case "VOICE_TCP_TIMEOUT", "VOICE_TCP_RESET", "VOICE_TLS_FAILURE", "VOICE_WS_FAILURE", "VOICE_READY_TIMEOUT":
		if strings.HasSuffix(r.Host, ".discord.media") {
			return "Voice Gateway"
		}
	}
	return ""
}

// This projection is also sent to the local adviser. Never pass a report,
// endpoint, credentials, operator text or raw subprocess output to the model.
type rtcEvidence struct {
	Confidence, LastDrop                                                                   string
	Unrelated, Malformed, Stale, ConnectedMS, Repetitions                                  int
	Component, Stage, Code, Cause, Queue, Profile                                          string
	UDPVariant, TLSVariant, Sent, Received, Queued, LuaCalls, VoiceACK, StableMS, Failures int
	WebRuns                                                                                int
}

func (r rtcReport) evidence(v rtcVariant, webRuns, failures int) *rtcEvidence {
	e := &rtcEvidence{Component: r.component(), UDPVariant: v.udp, TLSVariant: v.tls, Sent: r.Sent, Received: r.Received, Queued: r.Packets, LuaCalls: r.LuaCalls, VoiceACK: r.VoiceACK, StableMS: r.StableMS, WebRuns: webRuns, Failures: failures}
	e.Unrelated, e.Malformed, e.Stale, e.ConnectedMS = r.Unrelated, r.Malformed, r.Stale, r.ConnectedMS
	e.LastDrop = safeDiscoveryCause(r.LastDrop)
	e.Confidence = r.confidence()
	if slices.Contains(rtcSteps, r.Failed) {
		e.Stage = r.Failed
	}
	switch r.Code {
	case "VOICE_TCP_TIMEOUT", "VOICE_TCP_RESET", "VOICE_TLS_FAILURE", "VOICE_WS_FAILURE", "VOICE_READY_TIMEOUT", "UDP_DISCOVERY_TIMEOUT", "UDP_ICMP_ERROR", "RTC_DISCONNECTED", "RTC_UNSTABLE", "GATEWAY_TIMEOUT", "GATEWAY_RESET", "GATEWAY_WS_FAILURE", "GATEWAY_TLS_FAILURE", "NFQUEUE_NOT_MATCHED", "PROFILE_NOT_MATCHED", "DAVE_NEGOTIATION_FAILURE", "UDP_DISCOVERY_INVALID", "UDP_DISCOVERY_UNRELATED", "DISCORD_RATE_LIMIT", "BOT_AUTH_FAILED", "BOT_PERMISSION_ERROR", "BOT_CONFIG_ERROR", "BOT_CHANNEL_BUSY", "BOT_API_UNAVAILABLE", "DISCORD_SESSION_INVALID", "DISCORD_SERVICE_ERROR", "VOICE_DNS_FAILURE", "GATEWAY_DNS_FAILURE", "UDP_ROUTE_FAILURE", "VOICE_VERSION_UNSUPPORTED", "VOICE_SERVER_CHANGED", "VOICE_SERVER_INVALID", "VOICE_SERVER_UPDATE_TIMEOUT", "TEST_ENVIRONMENT_ERROR", "INCOMPLETE_REPORT":
		e.Code = r.Code
	default:
		if r.Code != "" {
			e.Code = "UNKNOWN_FAILURE"
		}
	}
	switch r.Cause {
	case "VOICE_HEARTBEAT", "GATEWAY_HEARTBEAT", "UDP_MAPPING_CHANGED", "UDP_RECHECK_TIMEOUT", "STABILITY_TIMEOUT", "ENDPOINT_HOST", "ENDPOINT_FORMAT", "ENDPOINT_PATH", "ENDPOINT_PORT", "ENDPOINT_SCHEME":
		e.Cause = r.Cause
	default:
		e.Cause = safeDiscoveryCause(r.Cause)
	}
	switch r.Queue {
	case "VERIFIED", "NFQUEUE_NOT_MATCHED", "N/A":
		e.Queue = r.Queue
	}
	switch r.Profile {
	case "NO_UDP_PROFILE", "PROFILE_NOT_MATCHED", "discord_ip_discovery · fake", "N/A":
		e.Profile = r.Profile
	}
	return e
}

const rtcWindow = 30 * time.Minute

type rtcSample struct {
	report    rtcReport
	variant   rtcVariant
	component string
}
type rtcHistory []rtcSample

// One final outcome per profile in this network, configuration and tool epoch.
// Prior passing sessions of a failed confirmation are not independent votes.
func (b *strategyLedger) rtcHistory(c rtcSettings, now time.Time) rtcHistory {
	var h rtcHistory
	if !c.Enabled || now.Before(b.RTCHold) || now.Before(b.RateUntil) {
		return nil
	}
	seen := map[string]bool{}
	for i := len(b.RTC) - 1; i >= 0; i-- {
		r := b.RTC[i]
		row := b.Rows[r.Strategy]
		if row == nil || r.Scope != c.scope() || r.Epoch != b.Epoch || r.At.After(now) || now.Sub(r.At) > rtcWindow || r.ID == "" || row.RTCID != r.ID || seen[r.Strategy] {
			continue
		}
		seen[r.Strategy] = true
		if r.verdict() == testUnclear || (r.verdict() == testPass && !row.RTCVerified) {
			continue
		}
		v, _ := parseRTC(row.Args)
		component := r.component()
		if component == "UDP" && v.udp > 0 && (r.LuaCalls <= 0 || r.Profile != "discord_ip_discovery · fake") {
			continue
		}
		h = append(h, rtcSample{r, v, component})
	}
	return h
}
func (h rtcHistory) streak(component string) int {
	if component == "" {
		return 0
	}
	n := 0
	for _, s := range h {
		if s.component != component {
			break
		}
		n++
	}
	return n
}
func (h rtcHistory) first(p zStrategy, row *strategyRecord) bool {
	if _, ok := parseRTC(p.Args); ok {
		return true
	}
	if len(h) == 0 {
		return false
	}
	return h[0].component != "" && (h[0].report.Strategy == draftHash(row.Args) || h.streak(h[0].component) >= 2)
}
func (v rtcVariant) key(component string) int {
	if component == "UDP" {
		return v.udp
	}
	return v.tls
}
func (v rtcVariant) label(component string) string {
	if component == "UDP" {
		if v.udp == 0 {
			return "без профиля Discovery"
		}
		return fmt.Sprintf("Discovery · повторов %d", v.udp)
	}
	if v.tls == 0 {
		return "общий профиль TLS"
	}
	return rtcTLS[v.tls]
}

type rtcOption struct {
	profile                          zStrategy
	parent, run, reason, description string
	rank                             int
}

func (b *strategyLedger) rtcOptions(c rtcSettings, now time.Time) []rtcOption {
	h := b.rtcHistory(c, now)
	if len(h) == 0 || h[0].component == "" {
		return nil
	}
	failure := h[0]
	component := failure.component
	var choices []rtcOption
	// Transfer only a preference across servers. Never infer equivalence
	// between two different endpoints or treat previous success as proof.
	count := len(rtcTLS)
	if component == "UDP" {
		count = len(rtcUDP)
	}
	for j := 1; j < count; j++ {
		if j == failure.variant.key(component) || (component == "UDP" && b.discoveryDelay(c, j, now).After(now)) {
			continue
		}
		v := failure.variant
		if component == "UDP" {
			v.udp = j
		} else {
			v.tls = j
		}
		p := v.profile()
		if !b.available(p, c) {
			continue
		}
		pass, fail, same := 0, 0, 0
		for _, s := range h {
			if s.variant.key(component) != j {
				continue
			}
			if s.report.Status == testPass {
				pass++
				continue
			}
			if s.component != component {
				continue
			}
			fail++
			if sameRTCTarget(s.report, failure.report, component) {
				same++
			}
		}
		if same >= 2 && pass == 0 {
			continue
		}
		delta := component + " · " + failure.variant.label(component) + " → " + v.label(component)
		reason := fmt.Sprintf("Discord RTC · %s · %s · подряд %d · у варианта %d успехов, %d отказов за 30 мин", failure.report.diagnosis(), delta, h.streak(component), pass, fail)
		choices = append(choices, rtcOption{p, failure.report.Strategy, failure.report.ID, reason, delta, pass - fail})
	}
	slices.SortStableFunc(choices, func(a, b rtcOption) int { return b.rank - a.rank })
	return choices
}
func sameRTCTarget(a, b rtcReport, component string) bool {
	if a.Host == "" || a.Host != b.Host {
		return false
	}
	if component == "UDP" {
		return a.IP != "" && a.IP == b.IP && a.Port > 0 && a.Port == b.Port
	}
	return a.Voice.IP != "" && a.Voice.IP == b.Voice.IP && a.Voice.Port > 0 && a.Voice.Port == b.Voice.Port
}
func (b *strategyLedger) available(p zStrategy, c rtcSettings) bool {
	r := b.Rows[draftHash(p.Args)]
	if r == nil {
		return true
	}
	if r.Status != archivedState && r.Status != rejectedState {
		return false
	}
	return r.Epoch < b.Epoch || (r.RTCResult == testFail && r.RTCScope != "" && r.RTCScope != c.scope())
}
