package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"time"
)

const globalEgressID = "global"

type GlobalEgressPolicy struct {
	Order    []string `json:"order"`
	Mode     string   `json:"mode"`
	IfDown   string   `json:"ifDown"`
	Country  string   `json:"country,omitempty"`
	AutoApps bool     `json:"autoApps,omitempty"`
}

func validateGlobalEgress(g *GlobalEgressPolicy) error {
	if g == nil {
		return nil
	}
	switch g.Mode {
	case "priority", "adaptive", "latency", "stability", "manual":
	case "geo":
		if !geoCountry.MatchString(g.Country) || g.IfDown != "block" {
			return fmt.Errorf("строгая геолокация требует код страны ISO и блокировку при отказе")
		}
	default:
		return fmt.Errorf("неизвестный режим глобальной политики %q", g.Mode)
	}
	if len(g.Order) == 0 || len(g.Order) > 16 {
		return fmt.Errorf("глобальная политика требует от одного до 16 выходов")
	}
	if g.AutoApps && (g.Mode != "adaptive" || len(g.Order) < 2) {
		return fmt.Errorf("автовыявление приложений требует адаптивной политики с резервом")
	}
	if g.IfDown != "block" && g.IfDown != "direct" {
		return fmt.Errorf("глобальная политика требует явно выбрать Block или Direct при отказе")
	}
	seen := map[string]bool{globalEgressID: true, "block": true}
	for _, id := range g.Order {
		if !egressIDPattern.MatchString(id) || seen[id] {
			return fmt.Errorf("повторный или недопустимый глобальный выход %q", id)
		}
		seen[id] = true
	}
	return nil
}

func (g *GlobalEgressPolicy) usesMetrics() bool {
	return g != nil && (g.Mode == "latency" || g.Mode == "stability")
}

func (g *GlobalEgressPolicy) fallback() ExitPolicy {
	policy := ExitPolicy{IfDown: g.IfDown}
	if g.Mode != "manual" {
		policy.Reserves = g.Order[1:]
	}
	return policy
}

func (c adaptiveController) chooseGlobal() (string, string, string) {
	g := c.global
	if g == nil || len(g.Order) == 0 {
		return "block", "bad", "Глобальная политика не настроена"
	}
	if g.strictGeo() {
		for i, id := range g.Order {
			proof, verified := c.geo[id]
			if verified && c.available[id].up && proof.Iface == c.interfaces[id] {
				if i == 0 {
					return id, "ok", ""
				}
				return id, "warn", "Страна подтверждена на резерве " + lookupName(c.available, id)
			}
		}
		return "block", "bad", "Нет доступного выхода с подтверждённой страной " + g.Country
	}
	primary := g.Order[0]
	policy := g.fallback()
	lookup := func(id string) (egressStatus, bool) {
		s, _ := c.available.lookup(id)
		if s.name == "" {
			s.name = id
		}
		return s, true
	}
	current, state, why := chooseExit(primary, policy, lookup)
	if !c.act || !g.usesMetrics() || current == "block" {
		return current, state, why
	}
	ranking := func(rows []qualityResult) egressRanking {
		r := rankedEgress(primary, policy, c.available, c.interfaces, rows, c.target, c.now)
		if g.Mode == "latency" {
			slices.SortStableFunc(r, func(a, b egressRecommendation) int {
				switch {
				case a.RTT < b.RTT:
					return -1
				case a.RTT > b.RTT:
					return 1
				default:
					return 0
				}
			})
		}
		return r
	}
	live, prior := ranking(c.samples), ranking(c.previous)
	best, old := live.best(), prior.best()
	if best == nil || old == nil || best.Exit != old.Exit || best.Exit == current || old.SampledAt >= best.SampledAt {
		return current, state, why
	}
	improves := func(rows egressRanking, selected egressRecommendation) bool {
		for _, baseline := range rows {
			if baseline.Exit == current {
				if g.Mode == "latency" {
					return selected.Loss <= baseline.Loss+2 && baseline.RTT-selected.RTT >= 10 && selected.RTT <= baseline.RTT*0.85
				}
				return rows.improves(current, selected)
			}
		}
		return false
	}
	if !improves(live, *best) || !improves(prior, *old) {
		return current, state, why
	}
	return best.Exit, "warn", "Глобальная политика по двум сериям ICMP → " + lookupName(c.available, best.Exit)
}

func lookupName(available egressSnapshot, id string) string {
	if name := available[id].name; name != "" {
		return name
	}
	return id
}

// The probe is evidence about one IP and HTTPS port on two named exits.
// Hostnames and failures without a responding control cannot affect routing.
func (c adaptiveController) globalHTTPSReserve() (netip.AddrPort, string, pathDiagnostic) {
	if c.global == nil || c.global.Mode != "adaptive" || !c.act || len(c.global.Order) < 2 {
		return netip.AddrPort{}, "", pathDiagnostic{}
	}
	primary := c.global.Order[0]
	if !c.available[primary].up {
		return netip.AddrPort{}, "", pathDiagnostic{}
	}
	endpoint, err := url.Parse(cfg("vpn.probeUrl", "https://1.1.1.1"))
	if err != nil || endpoint.Scheme != "https" {
		return netip.AddrPort{}, "", pathDiagnostic{}
	}
	port := endpoint.Port()
	if port == "" {
		port = "443"
	}
	target, err := netip.ParseAddrPort(endpoint.Hostname() + ":" + port)
	if err != nil || !target.Addr().Is4() || target.Port() == 0 {
		return netip.AddrPort{}, "", pathDiagnostic{}
	}
	for _, diagnostic := range recentPathDiagnostics(c.now.Unix()) {
		reserve := diagnostic.controlExit
		if diagnostic.Exit != primary || diagnostic.Scope != "control-responded" ||
			!slices.Contains(c.global.Order[1:], reserve) || !c.available[reserve].up {
			continue
		}
		switch diagnostic.Cause {
		case "tcp-connect-failed", "tls-handshake", "tls-certificate", "http-451-reported", "timeout-undetermined":
			return target, reserve, diagnostic
		}
	}
	return netip.AddrPort{}, "", pathDiagnostic{}
}

func pathDiagnosticExpiry(d pathDiagnostic) string {
	return time.Unix(d.ObservedAt+pathDiagnosisMaxAge, 0).Local().Format(time.DateTime)
}
