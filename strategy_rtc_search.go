package main

import (
	"fmt"
	"strings"
	"time"
)

// Prefix only locally compiled, bounded alternatives. A prefix is matched
// before any generic TLS / QUIC fallback and cannot replace the web recipe.
var rtcUDP = []string{"", "--filter-udp=* --filter-l7=discord --payload=discord_ip_discovery --lua-desync=fake:blob=0x0000000000000000:repeats=1", "--filter-udp=* --filter-l7=discord --payload=discord_ip_discovery --lua-desync=fake:blob=0x0000000000000000:repeats=2"}
var rtcTLS = []string{"", "multisplit", "fake", "multidisorder"}

type rtcVariant struct {
	base     string
	udp, tls int
}

func (v rtcVariant) profile() zStrategy {
	prefix := ""
	if v.udp != 0 {
		prefix += rtcUDP[v.udp] + " --new "
	}
	if v.tls != 0 {
		prefix += "--filter-tcp=* --hostlist-domains=discord.media --payload=tls_client_hello " + zapretStepArgs[rtcTLS[v.tls]] + " --new "
	}
	args := zapretProfileHeader + " " + prefix + strings.TrimPrefix(v.base, zapretProfileHeader+" ")
	return zStrategy{Args: args, Name: fmt.Sprintf("RTC U%d T%d · %s", v.udp, v.tls, draftHash(v.base)[:10])}
}
func parseRTC(args string) (rtcVariant, bool) {
	v := rtcVariant{base: args}
	if !strings.HasPrefix(args, zapretProfileHeader+" --filter-udp=* ") && !strings.HasPrefix(args, zapretProfileHeader+" --filter-tcp=* ") {
		return v, false
	}
	rest := strings.TrimPrefix(args, zapretProfileHeader+" ")
	for i, udp := range rtcUDP[1:] {
		if tail, ok := strings.CutPrefix(rest, udp+" --new "); ok {
			v.udp = i + 1
			rest = tail
			break
		}
	}
	for i, method := range rtcTLS[1:] {
		if tail, ok := strings.CutPrefix(rest, "--filter-tcp=* --hostlist-domains=discord.media --payload=tls_client_hello "+zapretStepArgs[method]+" --new "); ok {
			v.tls = i + 1
			rest = tail
			break
		}
	}
	if v.tls+v.udp == 0 || strings.Contains(rest, "--filter-tcp=*") || strings.Contains(rest, "--filter-udp=*") {
		return v, false
	}
	v.base = zapretProfileHeader + " " + rest
	return v, eligiblePoolArgs(v.base) && v.profile().Args == args
}

func (b *strategyLedger) keepRTC(r rtcReport, at time.Time) {
	if r.At.IsZero() {
		r.At = at
	}
	r.Tools = b.Tools
	r.Epoch = b.Epoch
	for i := len(b.RTC) - 1; i >= 0; i-- {
		prev := b.RTC[i]
		if prev.Scope != r.Scope || prev.Strategy != r.Strategy {
			continue
		}
		if prev.Code != r.Code || prev.Host != r.Host || prev.IP != r.IP || prev.Port != r.Port {
			reason := "Изменился результат RTC"
			if prev.Host != r.Host || prev.IP != r.IP || prev.Port != r.Port {
				reason = "Сменилась цель RTC, прямое сравнение ограничено"
			}
			b.note(at, r.Name, prev.Status+" "+prev.Code, r.Status+" "+r.Code, reason)
		}
		break
	}
	b.RTC = append(b.RTC, r)
	if len(b.RTC) > 128 {
		b.RTC = b.RTC[len(b.RTC)-128:]
	}
	if r.Kind == "baseline" {
		b.RTCBase = r
		b.RTCNext = at.Add(verificationPeriod())
	}
	if r.Code == "DISCORD_RATE_LIMIT" || r.ObservedCode == "DISCORD_RATE_LIMIT" {
		until := at.Add(time.Duration(max(300, min(86400, r.Retry))) * time.Second)
		if until.After(b.RateUntil) {
			b.RateUntil = until
		}
		b.RTCNext, b.RTCHold = b.RateUntil, b.RateUntil
		return
	}
	if r.endpointRejected() {
		// Parsing precedes Voice DNS and UDP. Another unprocessed baseline
		// cannot confirm a candidate or repair a rejected endpoint.
		b.RTCHold = time.Time{}
		return
	}
	if r.Code == "PROFILE_NOT_MATCHED" && r.Kind != "baseline" {
		return
	}
	if r.verdict() == testUnclear {
		wait := retryPeriod()
		switch r.Code {
		case "BOT_AUTH_FAILED", "BOT_CONFIG_ERROR", "BOT_PERMISSION_ERROR", "DAVE_NEGOTIATION_FAILURE", "VOICE_VERSION_UNSUPPORTED":
			wait = 6 * time.Hour
		}
		b.RTCNext = at.Add(wait)
		b.RTCHold = at.Add(wait)
	} else {
		b.RTCHold = time.Time{}
	}
}
func (b *strategyLedger) rtcTask(c rtcSettings, now time.Time, manual bool) strategyTask {
	if !c.Enabled {
		return strategyTask{}
	}
	if now.Before(b.RateUntil) {
		if c.Required || manual {
			return strategyTask{why: "Discord ограничил частоту запросов до " + strategyClock(b.RateUntil)}
		}
		return strategyTask{}
	}
	if manual || b.RTCBase.Scope != c.scope() || !now.Before(b.RTCNext) {
		return strategyTask{rtcBaseline, "Проверка настроек и голосового подключения", nil}
	}
	if c.Required && now.Before(b.RTCHold) {
		why := "Проверка Discord RTC отложена"
		if n := len(b.RTC); n > 0 && b.RTC[n-1].Scope == c.scope() {
			why += " · " + b.RTC[n-1].safeFailure()
		}
		return strategyTask{why: why + " · повтор в " + strategyClock(b.RTCHold)}
	}
	return strategyTask{}
}
func (r *strategyRecord) coverage(c rtcSettings) string {
	if !r.Web && (r.Success.IsZero() || r.Result != testPass) {
		if c.Enabled && r.RTCScope == c.scope() && r.RTCResult == testFail {
			return "RTC FAIL · веб-допуск отсутствует"
		}
		return "NOT_TESTED"
	}
	if c.Enabled && r.RTCVerified && c.scope() == r.RTCScope {
		return "YouTube + Discord Web + RTC Connection"
	}
	detail := "YouTube + Discord Web · RTC NOT_TESTED"
	if c.Enabled && r.RTCScope == c.scope() && r.RTCID != "" {
		detail = "YouTube + Discord Web · RTC " + r.RTCResult
	}
	if c.mandatory() {
		detail = "PARTIALLY_VERIFIED · " + detail
	}
	return detail
}

func (r rtcReport) endpointRejected() bool {
	return r.Code == "VOICE_SERVER_INVALID" && r.Failed == "voice_server" && r.Sent == 0 && r.ObservedCode != "DISCORD_RATE_LIMIT"
}

func (r rtcReport) localRetry() bool {
	return r.endpointRejected() || r.Code == "PROFILE_NOT_MATCHED" && r.ObservedCode != "DISCORD_RATE_LIMIT"
}

func (r rtcReport) safeFailure() string {
	e := r.evidence(rtcVariant{}, 0, 0)
	return strings.TrimSpace(e.Stage + " " + e.Code + " " + e.Cause)
}

// Only the last candidate can trigger this fast path. Stop front-loading
// the session once a candidate has progressed beyond endpoint validation.
func (b *strategyLedger) startWithRTC(c rtcSettings, now time.Time, p zStrategy, row *strategyRecord) bool {
	for i := len(b.RTC) - 1; i >= 0; i-- {
		r := b.RTC[i]
		if r.Kind == "baseline" || r.Scope != c.scope() || r.Epoch != b.Epoch || r.At.After(now) {
			continue
		}
		if r.endpointRejected() && now.Sub(r.At) <= rtcWindow {
			return true
		}
		break
	}
	return b.rtcHistory(c, now).first(p, row)
}

// 1.9.170 persisted a global hold and overwrote the daily baseline deadline
// after VOICE_SERVER_INVALID. Repair just that pair, for this RTC revision.
// Never erase unrelated cooldowns, Discord limits or proof requirements.
func (b *strategyLedger) restoreEndpointQueue(c rtcSettings, now time.Time) {
	if !c.Enabled || len(b.RTC) == 0 || b.RTCHold.IsZero() || !b.RTCHold.Equal(b.RTCNext) || now.Before(b.RateUntil) {
		return
	}
	r := b.RTC[len(b.RTC)-1]
	if !r.endpointRejected() || r.Scope != c.scope() || r.Epoch != b.Epoch || b.RTCBase.Scope != r.Scope || b.RTCBase.At.IsZero() {
		return
	}
	b.RTCHold = time.Time{}
	b.RTCNext = b.RTCBase.At.Add(verificationPeriod())
	if row := b.Rows[r.Strategy]; row != nil && row.RTCID == r.ID && row.RTCScope == r.Scope && row.Result == testUnclear {
		if b.Pause.Equal(row.Last.Add(time.Minute)) {
			b.Pause = time.Time{}
		}
		if row.Next.Equal(row.Last.Add(retryPeriod())) || row.Next.Equal(row.Last.Add(6*time.Hour)) {
			row.Next = now
		}
	}
	b.appendEvent(strategyEvent{At: now.UTC(), Kind: "Возобновление", Detail: "Снята общая пауза после VOICE_SERVER_INVALID. Допуск требует полной проверки RTC"})
}
