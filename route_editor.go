package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

var unsafeRuleTag = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

func safeRuleTag(tag string) string {
	if len(tag) > 120 || unsafeRuleTag.MatchString(tag) {
		return fmt.Sprintf("r_%x", sha256.Sum256([]byte(tag)))
	}
	return tag
}

// Each profile can be emitted for explicit members, LAN prefixes and the
// ingress fallback. Use the same keys for the UI and for DNS reconciliation.
func profileRulePrefixes(model Routes, zones []IngressZone) map[string][]string {
	out := make(map[string][]string, len(model.Profiles))
	for i, p := range model.Profiles {
		out[p.ID] = []string{p.ID}
		if i == 0 && len(zones) > 0 {
			out[p.ID] = append(out[p.ID], "lan/"+p.ID)
		}
	}
	for _, entry := range orderedLANPolicies(model, zones) {
		if id := entry.Object.Profile; entry.Object.Type == "network" && id != "" {
			out[id] = append(out[id], "lan_"+entry.ID)
		}
	}
	if e := routingDNS; e != nil && len(model.Profiles) != 0 {
		e.mu.Lock()
		ips := slices.Collect(maps.Keys(e.private))
		e.mu.Unlock()
		slices.Sort(ips)
		for _, ip := range ips {
			id := lanProfile(model, zones, ip)
			if _, ok := out[id]; ok {
				out[id] = append(out[id], privateRulePrefix(ip, id))
			}
		}
	}
	return out
}

func privateRulePrefix(ip, profile string) string { return "private/" + ip + "/" + profile }

func routeRevision(model Routes) string {
	data, _ := json.Marshal(model)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

var errStaleRouteEdit = errors.New("изменение отклонено. Маршруты изменились. Обновите страницу и повторите изменение")

// Preview and commit operate on the same normalized draft. Commit rechecks
// the revision under the network lease before touching the journal.
func prepareRouteEdit(n *Routes, revision string) error {
	rtMu.Lock()
	before := rt
	rtMu.Unlock()
	if revision == "" || revision != routeRevision(before) {
		return errStaleRouteEdit
	}
	if n.LAN == nil && len(before.LAN) > 0 {
		n.LAN = maps.Clone(before.LAN)
	}
	for id, old := range before.LAN {
		after, exists := n.LAN[id]
		if !exists || after.Interface != old.Interface || after.Type != old.Type || after.Via != old.Via {
			return fmt.Errorf("%s: регистрацию нужно менять в «Клиенты и сети»", id)
		}
	}
	if n.Clients == nil {
		n.Clients = map[string]string{}
	}
	if n.Overrides == nil {
		n.Overrides = map[string][]Rule{}
	}
	if n.Policy == nil {
		n.Policy = map[string]ExitPolicy{}
	}
	if err := validateRoutes(n); err != nil {
		return err
	}
	return validateRouteEdits(*n)
}

type previewRule struct {
	Scope     string `json:"scope"`
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Condition string `json:"condition"`
	Exit      string `json:"exit"`
	Disabled  bool   `json:"disabled,omitempty"`
}

func previewRouteRules(model Routes) []previewRule {
	var out []previewRule
	add := func(scope string, rules []Rule) {
		for _, r := range rules {
			kind, condition := "manual", matchText(r)
			if id, ok := serviceID(r); ok {
				kind, condition = "service", model.Services[id].Name
				if label := model.Services[id].LearnDPI; label != "" {
					condition += " · автодополнение nDPI · " + label
					if model.Services[id].RouteML {
						condition += " · маршрутизация по ML"
					}
					if model.Services[id].CorrectFallback {
						condition += " · исправлять «Всё остальное» по первой метке"
					}
				}
			} else if r.Last {
				kind, condition = "default", ""
			} else if r.Preset != "" {
				kind, condition = "preset", r.Preset
			} else if name, ok := ruleApplication(r); ok {
				kind, condition = "application", name
			} else if name, ok, _ := dpiRuleLabel(r); ok {
				kind, condition = "dpi", name
			}
			out = append(out, previewRule{scope, r.ID, kind, condition, r.Exit, r.Disabled})
		}
	}
	for _, p := range model.Profiles {
		add(p.Name, p.Rules)
	}
	for _, ip := range slices.Sorted(maps.Keys(model.Overrides)) {
		add(ip, model.Overrides[ip])
	}
	return out
}

func validateRouteEdits(model Routes) error {
	if (model.Global.StrictGeo() || applicationGeoEnabled(model.Applications)) && !Sim {
		if _, err := configuredGeoEndpoint(); err != nil {
			return err
		}
	}
	if model.Global != nil {
		for _, id := range model.Global.Order {
			if provider := findEgress(id); provider == nil || provider.Exit() == nil {
				return fmt.Errorf("глобальная политика: неизвестный выход %q", id)
			}
		}
	}
	return validateRouteStructure(model)
}

// Environment-independent invariants for both stored and edited policies.
func validateRouteStructure(model Routes) error {
	usedTags := map[string]bool{}
	usedSets := map[string]bool{}
	check := func(owner string, rules []Rule) error {
		seen := map[string]string{}
		for i, rule := range rules {
			tag := owner + "_" + rule.ID
			name := routeAddressSet(tag)
			if !egressIDPattern.MatchString(rule.ID) || usedTags[safeRuleTag(tag)] || usedSets[name] {
				return fmt.Errorf("%s: повторный или недопустимый ID правила %q", owner, rule.ID)
			}
			usedTags[safeRuleTag(tag)], usedSets[name] = true, true
			if rule.Last {
				if i != len(rules)-1 || rule.Disabled {
					return fmt.Errorf("%s: правило по умолчанию должно быть последним и включённым", owner)
				}
				continue
			}
			if rule.Preset != "" {
				if _, ok := presets[rule.Preset]; !ok {
					return fmt.Errorf("%s: неизвестный пресет %q", owner, rule.Preset)
				}
			} else if strings.TrimSpace(rule.Match) == "" {
				return fmt.Errorf("%s: у правила %q отсутствует условие", owner, rule.ID)
			}
			if rule.Disabled {
				continue
			}
			parts := matchTokens(strings.ToLower(ruleCondition(model, rule)))
			slices.Sort(parts)
			key := strings.Join(slices.Compact(parts), ",")
			if prior := seen[key]; prior != "" {
				return fmt.Errorf("%s: правило %q перекрыто правилом %q с тем же условием", owner, rule.ID, prior)
			}
			seen[key] = rule.ID
		}
		return nil
	}
	profiles := map[string]bool{}
	for _, profile := range model.Profiles {
		id := reID.ReplaceAllString(profile.ID, "_")
		if profile.ID == globalEgressID || !egressIDPattern.MatchString(profile.ID) || profiles[id] {
			return fmt.Errorf("недопустимый ID профиля %q", profile.ID)
		}
		profiles[id] = true
		if err := check(profile.ID, profile.Rules); err != nil {
			return err
		}
	}
	for addr, rules := range model.Overrides {
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is4() || addr != ip.String() {
			return fmt.Errorf("неверный IPv4 клиента %q", addr)
		}
		if err := check("ov_"+addr, rules); err != nil {
			return err
		}
	}
	return nil
}

// Migrate only explicit profile references. Exit "global" and inherited
// LAN settings must continue to refer to the global policy.
func migrateReservedProfile(m *Routes) bool {
	index := -1
	ids := map[string]bool{}
	for i, p := range m.Profiles {
		ids[reID.ReplaceAllString(p.ID, "_")] = true
		if p.ID == globalEgressID {
			if index >= 0 {
				return false
			}
			index = i
		}
	}
	if index < 0 {
		return false
	}
	id := "legacy_global"
	for i := 1; ids[id]; i++ {
		id = fmt.Sprintf("legacy_global_%d", i)
	}
	m.Profiles[index].ID = id
	for ip, p := range m.Clients {
		if p == globalEgressID {
			m.Clients[ip] = id
		}
	}
	for k, o := range m.LAN {
		if o.Profile == globalEgressID {
			o.Profile = id
			m.LAN[k] = o
		}
	}
	return true
}
