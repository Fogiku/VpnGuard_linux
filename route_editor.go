package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
	return out
}

func routeRevision(model Routes) string {
	data, _ := json.Marshal(model)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func validateRouteEdits(model Routes) error {
	if (model.Global.strictGeo() || applicationGeoEnabled(model.Applications)) && !Sim {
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
			parts := strings.FieldsFunc(strings.ToLower(model.condition(rule)), func(c rune) bool {
				return c == ',' || c == ' ' || c == '\n' || c == '\t'
			})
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
		if !egressIDPattern.MatchString(profile.ID) || profiles[id] {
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
