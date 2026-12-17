package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

func safeDiscoveryCause(cause string) string {
	switch cause {
	case "UDP_LENGTH", "UDP_PORT", "UDP_ADDRESS", "UDP_SSRC", "UDP_OTHER", "UDP_PACKET_LIMIT":
		return cause
	}
	return ""
}

func (r rtcReport) discoveryIssue() bool {
	return (r.Code == "UDP_DISCOVERY_INVALID" || r.Code == "UDP_DISCOVERY_UNRELATED") &&
		(r.Failed == "stability" || r.Failed == "udp_discovery") && r.ObservedCode != "DISCORD_RATE_LIMIT"
}
func (r rtcReport) independentRTC() bool { return r.endpointRejected() || r.discoveryIssue() }

func (r rtcReport) confidence() string {
	if r.verdict() == testUnclear {
		return "недостаточная"
	}
	if r.verdict() == testPass {
		return "сеанс подтверждён"
	}
	return "отказ зафиксирован"
}

func (b *strategyLedger) recentSession(r rtcReport, c rtcSettings, now time.Time) bool {
	return c.Enabled && r.Scope == c.scope() && r.Epoch == b.Epoch && r.Kind != "baseline" &&
		!r.At.After(now) && now.Sub(r.At) < rtcWindow
}

// Compare symptoms, not host identities. Never treat this as proof of
// filtering or as a failed vote in the transport ranker.
func (b *strategyLedger) sameSymptom(r rtcReport, now time.Time) int {
	n := 0
	for _, other := range b.RTC {
		if other.Epoch == r.Epoch && other.Scope == r.Scope && other.Kind != "baseline" && other.Code == r.Code &&
			other.Cause == r.Cause && other.Failed == r.Failed && !other.At.After(now) && now.Sub(other.At) < rtcWindow {
			n++
		}
	}
	return n
}

// Two inconclusive exchanges with the same UDP setting and symptom put
// that setting on hold for one window. A successful session clears it.
// Reports from the old parser have no cause and cannot suppress a new test.
func (b *strategyLedger) discoveryDelay(c rtcSettings, udp int, now time.Time) time.Time {
	if udp <= 0 {
		return time.Time{}
	}
	type symptom struct{ stage, code, cause string }
	seen := map[symptom]bool{}
	for i := len(b.RTC) - 1; i >= 0; i-- {
		r := b.RTC[i]
		row := b.Rows[r.Strategy]
		if row == nil || !b.recentSession(r, c, now) {
			continue
		}
		v, ok := parseRTC(row.Args)
		if !ok || v.udp != udp {
			continue
		}
		if r.verdict() == testPass {
			break
		}
		if !r.discoveryIssue() || safeDiscoveryCause(r.Cause) == "" {
			continue
		}
		key := symptom{r.Failed, r.Code, r.Cause}
		if seen[key] {
			return r.At.Add(rtcWindow)
		}
		seen[key] = true
	}
	return time.Time{}
}

func (b *strategyLedger) deferDiscovery(row *strategyRecord, c rtcSettings, now time.Time) bool {
	v, ok := parseRTC(row.Args)
	return ok && b.discoveryDelay(c, v.udp, now).After(now)
}

func (r rtcReport) drops() string {
	if r.Unrelated+r.Malformed+r.Stale == 0 {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("Посторонних %d · повреждённых %d · до запроса %d · %s", r.Unrelated, r.Malformed, r.Stale, safeDiscoveryCause(r.LastDrop)))
}

func (r rtcReport) progressIndex() int {
	if r.verdict() == testPass {
		return len(rtcSteps)
	}
	return slices.Index(rtcSteps, r.Failed)
}

func (b *strategyLedger) rtcDiagnosis(r rtcReport, now time.Time) string {
	items := []string{"Достоверность · " + r.confidence()}
	if r.ConnectedMS > 0 {
		items = append(items, "Подключение установлено")
	}
	if r.Code != "" {
		items = append(items, fmt.Sprintf("Таких же сбоев за 30 мин · %d", b.sameSymptom(r, now)))
	}
	if d := r.drops(); d != "" {
		items = append(items, d)
	}
	for i := len(b.RTC) - 1; i >= 0; i-- {
		prev := b.RTC[i]
		if prev.Kind == "baseline" || prev.Epoch != r.Epoch || prev.Scope != r.Scope || !prev.At.Before(r.At) || r.At.Sub(prev.At) > rtcWindow {
			continue
		}
		if prev.Strategy != r.Strategy && (r.Parent == "" || !strings.HasPrefix(prev.Strategy, r.Parent)) {
			continue
		}
		a, z := prev.progressIndex(), r.progressIndex()
		if a < 0 || z < 0 {
			break
		}
		comparison := "Тот же этап"
		if a < z {
			comparison = "Пройдено больше этапов"
		}
		if a > z {
			comparison = "Остановка раньше"
		}
		items = append(items, comparison+" · с профилем "+prev.Strategy[:min(12, len(prev.Strategy))])
		break
	}
	if r.discoveryIssue() {
		items = append(items, "Ответ Discovery не подтверждён · проверка других профилей")
	}
	return strings.Join(items, " · ")
}
