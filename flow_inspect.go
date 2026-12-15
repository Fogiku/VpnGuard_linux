package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A pin carries an exit, not the original rule. Replay the installed classifier
// read-only, on demand, using only the verified tuple from the current snapshot.
type flowExplanation struct {
	Current     string `json:"current"`
	Recommended string `json:"recommended"`
	Why         string `json:"why"`
	Evidence    string `json:"evidence"`
}

func flowRecommendation(m Routes, zones []IngressZone, r flowRow, app string) (Rule, string) {
	if app == "" || app == "Unknown" {
		return Rule{}, "Приложение не определено."
	}
	profile := lanProfile(m, zones, r.Source)
	sets := [][]Rule{m.Overrides[r.Source]}
	for _, p := range m.Profiles {
		if p.ID == profile {
			sets = append(sets, p.Rules)
			break
		}
	}
	reason := "У клиента нет активного правила для этого приложения."
	for _, rules := range sets {
		for _, rule := range rules {
			id, ok := serviceID(rule)
			if !ok || rule.Disabled {
				continue
			}
			s := m.Services[id]
			if !strings.EqualFold(app, s.LearnDPI) && !(s.LearnDPI == "" && strings.EqualFold(app, s.Name)) {
				continue
			}
			if !serviceAllowsPort(s, dpiRouteKey{r.Source, r.Destination, r.Protocol, r.DestinationPort}) {
				reason = "Транспорт или порт не входит в правило приложения."
				continue
			}
			return rule, ""
		}
	}
	return Rule{}, reason
}

func (m *flowModule) inspect(request flowRow) (flowExplanation, error) {
	result := flowExplanation{Current: "Нет данных", Recommended: "—"}
	view := m.pageSnapshot()
	if request.ConntrackID == nil || request.Zone != 0 || view.at.IsZero() || time.Since(view.at) > time.Minute || view.truncated {
		return result, errors.New("для разбора нужен свежий полный снимок IPv4 с ID и нулевой зоной")
	}
	for i, r := range view.rows {
		if r.ConntrackID == nil || dpiKey(r) != dpiKey(request) {
			continue
		}
		if r.GatewayProcess != "" {
			result.Why = "Локальный сокет шлюза."
			return result, nil
		}
		app := view.renderPage(i, 1, "")[0].Rows[0][11]
		rtMu.Lock()
		model := rt
		rtMu.Unlock()
		zones, _ := configuredIngress()
		owner := dpiSourceOwners(model, zones, wgMod.Clients(), time.Now())[r.Source]
		if owner == "" {
			result.Why = "Не удалось подтвердить устройство и входной интерфейс."
			return result, nil
		}
		rule, why := flowRecommendation(model, zones, r, app)
		if id, ok := serviceID(rule); ok {
			svc := model.Services[id]
			k := dpiRouteKey{r.Source, r.Destination, r.Protocol, r.DestinationPort}
			result.Evidence = learnedServices.flowProof(model, zones, owner, k, id, svc, time.Now())
		}
		result.Why = why
		if rule.ID != "" {
			title := rule.Title
			if title == "" {
				title = rule.ID
			}
			result.Recommended = fmt.Sprintf("%s · %s → %s", app, title, rule.Exit)
			result.Why = "Для сравнения нужно прочитать правила шлюза."
		}
		iface := dpiSourceInterface(owner)
		if Sim || iface == "" {
			return result, nil
		}
		_, mac, _ := strings.Cut(owner, "/")
		if !strings.HasPrefix(owner, "lan:") {
			mac = ""
		}
		body, _ := json.Marshal(map[string]any{"row": r, "iface": iface, "mac": mac})
		out, _, code := runJSONCommand(4*time.Second, string(body), "python3", "-I", "-c", flowSnapshotScript, "--explain")
		var decision struct {
			Mark uint32
			Tag  string
		}
		if code != 0 || json.Unmarshal([]byte(out), &decision) != nil || decision.Mark == 0 || decision.Mark > 255 {
			return result, nil
		}
		name := ruleLabels()[decision.Tag]
		if name == "" {
			name = decision.Tag
		}
		if name == "" {
			name = "Системное правило"
		}
		result.Current = name + " → " + flowPinLabel(decision.Mark<<16, view.resources)
		if rule.ID != "" {
			result.Why = "Сработало другое правило. Проверьте порядок правил, адреса и подтверждения ML."
			if isLastRule(model, zones, r.Source, decision.Tag) {
				result.Why = "Выбрано последнее правило. Ни одно предыдущее условие не подошло к этому подключению."
			} else if matchesFlowRule(model, zones, r.Source, rule.ID, decision.Tag) {
				result.Why = "Сейчас выбирается правило приложения."
			}
		}
		if pin := (r.Mark >> 16) & 255; pin != 0 && pin != decision.Mark {
			result.Why += " У открытого соединения сохранён другой выход."
		}
		return result, nil
	}
	return result, errors.New("соединение уже отсутствует в снимке")
}

func matchesFlowRule(model Routes, zones []IngressZone, client, id, tag string) bool {
	if tag == safeRuleTag("ov_"+client+"_"+id) {
		return true
	}
	for _, prefix := range profileRulePrefixes(model, zones)[lanProfile(model, zones, client)] {
		if tag == safeRuleTag(prefix+"_"+id) {
			return true
		}
	}
	return false
}

func isLastRule(m Routes, zones []IngressZone, client, tag string) bool {
	for _, r := range m.Overrides[client] {
		if r.Last && !r.Disabled && tag == safeRuleTag("ov_"+client+"_"+r.ID) {
			return true
		}
	}
	profile := lanProfile(m, zones, client)
	for _, p := range m.Profiles {
		if p.ID != profile {
			continue
		}
		for _, r := range p.Rules {
			if r.Last && !r.Disabled && matchesFlowRule(m, zones, client, r.ID, tag) {
				return true
			}
		}
	}
	return false
}

func (l *serviceLearning) flowProof(m Routes, zones []IngressZone, owner string, k dpiRouteKey, id string, s routeService, now time.Time) string {
	if !s.RouteML {
		return "Маршрутизация по ML для приложения выключена."
	}
	if !behaviorReady() || !dpiRoutingEnabled() {
		return "Не все условия для маршрутизации по ML включены."
	}
	if mlService(m, zones, k, s.LearnDPI) != id {
		return "Политика запрещает ML или несколько правил претендуют на этот поток."
	}
	l.Lock()
	defer l.Unlock()
	w := l.ml[k]
	if w.veto > now.Unix() {
		return "Из-за противоречивых данных маршрут по ML временно исключён."
	}
	count := 0
	if w.service == id && w.class.scope == mlScope(m, zones, k, owner) {
		for _, vote := range w.votes {
			if vote.at > now.Unix() {
				count++
			}
		}
	}
	return fmt.Sprintf("Согласованные прогнозы для этого адреса, транспорта и порта — %d из %d.", count, mlConfirmations)
}
