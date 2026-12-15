package main

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
)

// Retain only the catalog match, never the name or a TLS fingerprint.
func (o *dpiObservation) annotateHandshake(name string, h3 bool, custom flowCatalog) {
	family, _, _ := strings.Cut(strings.ToLower(o.Flow.Application), ".")
	switch {
	case o.Flow.Protocol == "tcp" && (family == "tls" || family == "https" || family == "unknown") && !h3:
		o.handshake = "TLS SNI"
	case o.Flow.Protocol == "udp" && family == "quic":
		o.handshake = "QUIC SNI"
		if h3 {
			o.handshake += " · HTTP/3"
		}
	default:
		return
	}
	name = dnsName(name)
	if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 || !strings.Contains(name, ".") {
		return
	}
	for _, part := range strings.Split(name, ".") {
		if !flowDomainLabel.MatchString(part) {
			return
		}
	}
	o.handshakeApp = catalogApp(name, custom)
}

func catalogApp(name string, custom flowCatalog) string {
	if name == "" {
		return ""
	}
	if app := custom.service(name); app != "" {
		return app
	}
	return builtinFlowRules.service(name)
}

type flowGroup struct {
	label string
	count int
}
type flowContext struct {
	group    flowGroup
	dns      string
	conflict bool
}

// Correlate only live, verified generations from the same owner/profile.
// Neighbours may supply a display hint or a veto, never training or votes.
func (l *behaviorLearner) correlate(view *flowModule, batch []behaviorInput, scopes, owners map[string]string, v *behaviorView, now time.Time) {
	if len(batch) == 0 {
		return
	}
	boundary, err := view.events.dpiBoundary()
	if err != nil || boundary.At.Before(view.at) {
		return
	}
	type anchor struct {
		at         float64
		dst, label string
	}
	groups := map[string][]anchor{}
	starts := map[string]float64{}
	for _, life := range boundary.Frame.Rows {
		r := life.Row
		if life.ObservedNewAt <= 0 || r.ConntrackID == nil || r.Zone != 0 {
			continue
		}
		gen := boundary.Frame.Epoch + "/" + life.Generation
		starts[gen] = life.ObservedNewAt
		e, ok := l.recent[serviceHash(gen)]
		if !ok || e.conflict || e.label == "" || e.key != dpiKey(r) || e.scope != scopes[r.Source+"/"+r.Protocol] || e.at.After(now) || now.Sub(e.at) >= dpiRouteTTL {
			continue
		}
		groups[r.Source] = append(groups[r.Source], anchor{life.ObservedNewAt, r.Destination, e.label})
	}
	hints := map[dpiRouteKey]dpiRouteHint{}
	for _, b := range batch {
		k := b.key
		hints[dpiRouteKey{k.Source, k.Destination, k.Protocol, k.DestinationPort}] = dpiRouteHint{owner: owners[k.Source]}
	}
	dns := routingDNS.serviceDNSNames(hints, now)
	custom := currentCatalog().custom
	v.context = map[string]flowContext{}
	for _, b := range batch {
		k, gen := b.key, b.generation
		n := dns[dpiRouteKey{k.Source, k.Destination, k.Protocol, k.DestinationPort}]
		var c flowContext
		if !n.at.After(b.at) {
			c.dns = catalogApp(n.name, custom)
		}
		if b.example.Label == "" && starts[gen] > 0 && v.previous[gen] == "" {
			same, ambiguous := false, false
			var g flowGroup
			for _, a := range groups[k.Source] {
				if math.Abs(starts[gen]-a.at) > 3 {
					continue
				}
				if g.label != "" && g.label != a.label {
					ambiguous = true
					break
				}
				g.label = a.label
				g.count++
				same = same || a.dst == k.Destination
			}
			if !ambiguous && g.count >= 2 && (same || g.label == v.predictions[gen] || g.label == c.dns) {
				c.group = g
			}
		}
		app := b.example.Label
		for _, other := range []string{v.previous[gen], b.handshakeApp, c.dns, c.group.label, v.predictions[gen]} {
			if other == "" {
				continue
			}
			if app != "" && !strings.EqualFold(app, other) {
				c.conflict = true
			}
			app = other
		}
		v.context[gen] = c
	}
}

type flowInsight struct {
	service, basis, confidence, proof, token, confirm string
}

func describeFlow(service, basis string, o dpiObservation, v *behaviorView) flowInsight {
	d := flowInsight{service: service, basis: basis, confidence: "Косвенная"}
	if service == "Unknown" {
		d.confidence = "Нет данных"
	}
	if strings.HasPrefix(basis, "nDPI") || strings.HasPrefix(basis, "Шлюз") {
		d.confidence = "Прямая метка"
	}
	if v == nil || o.generation == "" {
		return d
	}
	gen := o.generation
	c := v.context[gen]
	d.token = v.tokens[gen]
	d.confirm = v.guesses[gen]
	var proof []string
	if o.features != nil {
		proof = append(proof, fmt.Sprintf("Пакетов %d", o.features.Count()))
	}
	if o.handshakeApp != "" {
		proof = append(proof, o.handshake+" · "+o.handshakeApp)
	}
	if c.dns != "" {
		proof = append(proof, "DNS клиента · "+c.dns)
	}
	if c.group.count > 0 {
		proof = append(proof, fmt.Sprintf("Связанных потоков %d · %s", c.group.count, c.group.label))
	}
	guess := v.predictions[gen]
	if guess != "" {
		proof = append(proof, "ML · "+guess)
		if class, ok := v.strong[gen]; ok {
			proof = append(proof, fmt.Sprintf("Проверок ML по nDPI %d/3", v.validated[class]))
		}
	}
	if manual, ok := v.manual[gen]; ok {
		if manual.Label != "" {
			d.service, d.basis, d.confidence = manual.Label, "Выбор оператора", "Ручная"
		} else {
			reason := "Исключено из обучения"
			if manual.Kind == "wrong" {
				reason = "Отмечено как ошибка распознавания"
			}
			proof = append(proof, reason)
			if manual.Kind == "wrong" {
				d.service, d.basis, d.confidence = "Unknown", reason, "Отклонено"
			}
		}
	} else if c.conflict {
		d.confidence = "Конфликт"
		proof = append(proof, "Сигналы расходятся, маршрут по ML запрещён")
		if genericBehaviorLabel(o.Flow.Application) {
			d.service, d.basis = "Unknown", "Противоречивые признаки"
		}
		d.confirm = ""
	} else if genericBehaviorLabel(o.Flow.Application) {
		switch {
		case v.previous[gen] != "":
			d.service, d.basis, d.confidence = v.previous[gen], "nDPI · предыдущая метка этого соединения за последние 45 с", "Прямая метка"
		case o.handshakeApp != "":
			d.service, d.basis, d.confidence = o.handshakeApp, "Предположительно · "+o.handshake, "По имени"
		case c.dns != "":
			d.service, d.basis, d.confidence = c.dns, "Предположительно · DNS клиента", "По имени"
		case service != "Unknown":
		case guess != "":
			d.service, d.basis, d.confidence = guess, "Предположительно · ML · 3 похожих соединения", "Средняя"
			if _, ok := v.strong[gen]; ok {
				d.basis, d.confidence = "Предположительно · ML · высокое сходство с 5 соединениями", "Высокое сходство"
			}
		case c.group.count > 0:
			d.service, d.basis, d.confidence = c.group.label, "Предположительно · связанные соединения", "Косвенная"
		}
	}
	if d.confirm != d.service {
		d.confirm = ""
	}
	if len(proof) > 0 {
		d.proof = strings.Join(proof, ". ")
	}
	return d
}
