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

func (b *strategyLedger) rtcChoices(c rtcSettings, add func(zStrategy, string), now time.Time) {
	if !c.Enabled {
		return
	}
	for i := len(b.RTC) - 1; i >= 0; i-- {
		r := b.RTC[i]
		row := b.Rows[r.Strategy]
		if row == nil || r.Scope != c.scope() || row.Epoch != b.Epoch || row.RTCID != r.ID || r.verdict() != testFail || now.Sub(r.At) > verificationPeriod() {
			continue
		}
		v, _ := parseRTC(row.Args)
		reason := "Discord RTC · " + r.Code + " · " + row.Name
		switch r.Code {
		case "UDP_DISCOVERY_TIMEOUT", "UDP_ICMP_ERROR", "RTC_UNSTABLE":
			for j := 1; j < len(rtcUDP); j++ {
				if j != v.udp {
					next := v
					next.udp = j
					add(next.profile(), reason)
				}
			}
		case "VOICE_TCP_TIMEOUT", "VOICE_TCP_RESET", "VOICE_TLS_FAILURE", "VOICE_WS_FAILURE", "VOICE_READY_TIMEOUT":
			if strings.HasSuffix(r.Host, ".discord.media") {
				for j := 1; j < len(rtcTLS); j++ {
					if j != v.tls {
						next := v
						next.tls = j
						add(next.profile(), reason)
					}
				}
			}
		}
	}
}
func (b *strategyLedger) keepRTC(r rtcReport, at time.Time) {
	if r.At.IsZero() {
		r.At = at
	}
	r.Tools = b.Tools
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
	if r.verdict() == testUnclear {
		wait := retryPeriod()
		switch r.Code {
		case "BOT_AUTH_FAILED", "BOT_CONFIG_ERROR", "BOT_PERMISSION_ERROR", "DAVE_NEGOTIATION_FAILURE", "VOICE_VERSION_UNSUPPORTED":
			wait = 6 * time.Hour
		case "DISCORD_RATE_LIMIT":
			wait = time.Duration(max(300, min(86400, r.Retry))) * time.Second
			b.RateUntil = at.Add(wait)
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
			return strategyTask{why: "Discord ограничил частоту запросов до " + strategyTime(b.RateUntil)}
		}
		return strategyTask{}
	}
	if manual || b.RTCBase.Scope != c.scope() || !now.Before(b.RTCNext) {
		return strategyTask{rtcBaseline, "Проверка настроек и голосового подключения", nil}
	}
	if c.Required && now.Before(b.RTCHold) {
		return strategyTask{why: "Повтор Discord RTC после " + strategyTime(b.RTCHold)}
	}
	return strategyTask{}
}
func (r *strategyRecord) coverage(c rtcSettings) string {
	if !r.Web && (r.Success.IsZero() || r.Result != testPass) {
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
