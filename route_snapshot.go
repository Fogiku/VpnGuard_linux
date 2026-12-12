package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Снимок содержит только ресурсы VpnGuard. Правила MeduzaVPN и main не меняем.
type routeSnapshot struct {
	nft       string
	ingress   *string
	rules     [][]string
	defaults  map[string][]string
	resources []routeResource
}

type routeSnapshotData struct {
	Ingress   *string             `json:"ingress,omitempty"`
	NFT       string              `json:"nft"`
	Rules     [][]string          `json:"rules"`
	Defaults  map[string][]string `json:"defaults"`
	Resources []routeResource     `json:"resources,omitempty"`
}

func (s routeSnapshot) MarshalJSON() ([]byte, error) {
	return json.Marshal(routeSnapshotData{s.ingress, s.nft, s.rules, s.defaults, s.resources})
}
func (s *routeSnapshot) UnmarshalJSON(b []byte) error {
	var d routeSnapshotData
	if err := json.Unmarshal(b, &d); err != nil {
		return err
	}
	if d.Resources == nil {
		d.Resources = legacyRouteResources()
	}
	if err := validateRouteResources(d.Resources); err != nil {
		return err
	}
	s.ingress, s.nft, s.rules, s.defaults, s.resources = d.Ingress, d.NFT, d.Rules, d.Defaults, d.Resources
	return nil
}

func ownedRule(line string) ([]string, bool) {
	return resourceRule(line, legacyRouteResources())
}

func snapshotRoutes() (*routeSnapshot, error) {
	resources, err := currentRouteResources()
	if err != nil {
		return nil, err
	}
	s := &routeSnapshot{defaults: map[string][]string{}, resources: resources}
	// Отсутствие таблицы отличается от ошибки доступа к ядру.
	out, code := run("nft", "list", "tables")
	if code != 0 {
		return nil, fmt.Errorf("снимок nft: %s", out)
	}
	if strings.Contains(out, "table inet vpnguard\n") || strings.TrimSpace(out) == "table inet vpnguard" {
		s.nft, code = run("nft", "list", "table", "inet", "vpnguard")
		if code != 0 {
			return nil, fmt.Errorf("снимок таблицы nft: %s", s.nft)
		}
	}
	ingress := ""
	for _, table := range strings.Split(out, "\n") {
		if strings.TrimSpace(table) == "table inet "+ingressGuardTable {
			ingress, code = run("nft", "list", "table", "inet", ingressGuardTable)
			if code != 0 {
				return nil, fmt.Errorf("снимок защиты входов: %s", ingress)
			}
			break
		}
	}
	s.ingress = &ingress
	rules, routes, err := readIPv4Routing()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(rules, "\n") {
		if args, ok := resourceRule(line, resources); ok {
			s.rules = append(s.rules, args)
		}
	}
	if err := checkAdditionalRouteUse(resources, rules, routes); err != nil {
		return nil, err
	}
	s.defaults = resourceDefaults(routes, resources)
	return s, nil
}

func ownedDefaults(out string) map[string][]string {
	return resourceDefaults(out, legacyRouteResources())
}
func resourceDefaults(out string, resources []routeResource) map[string][]string {
	defaults := map[string][]string{}
	for _, table := range resourceTables(resources) {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || f[0] != "default" {
				continue
			}
			for i := 1; i+1 < len(f); i++ {
				if f[i] == "table" && f[i+1] == table {
					var replay []string
					for _, token := range f {
						if token != "linkdown" {
							replay = append(replay, token)
						}
					}
					defaults[table] = append(defaults[table], strings.Join(replay, " "))
				}
			}
		}
	}
	return defaults
}

func (s *routeSnapshot) restore() error {
	resources := s.resources
	if resources == nil {
		resources = legacyRouteResources()
	}
	if err := validateRouteResources(resources); err != nil {
		return err
	}
	var failures []string
	var flows *policyFlowRequest
	if liveKernel() && s.nft != "" {
		// Restoring network access takes precedence if conntrack cannot be read.
		tables, code := run("nft", "list", "tables")
		if code == 0 && slices.Contains(strings.Fields(tables), "vpnguard") {
			var err error
			flows, err = capturePlanFlows(compiledRoutes{}, Routes{})
			if err != nil {
				failures = append(failures, err.Error())
			}
		}
	}
	exec := func(name string, args ...string) {
		if out, code := run(name, args...); code != 0 {
			failures = append(failures, fmt.Sprintf("%s %v: %s", name, args, out))
		}
	}
	// Сначала таблицы и правила, затем соответствующие им метки nft.
	current, routeCode := run("ip", "-4", "-N", "-o", "route", "show", "table", "all")
	if routeCode != 0 {
		return fmt.Errorf("откат: чтение маршрутов: %s", current)
	}
	currentDefaults := resourceDefaults(current, resources)
	for _, table := range resourceTables(resources) {
		if strings.Join(currentDefaults[table], "\n") == strings.Join(s.defaults[table], "\n") {
			continue
		}
		if len(currentDefaults[table]) > 0 {
			exec("ip", "-4", "route", "flush", "table", table, "default")
		}
		for _, line := range s.defaults[table] {
			exec("ip", append([]string{"-4", "route", "add"}, strings.Fields(line)...)...)
		}
	}
	out, code := run("ip", "-4", "-N", "-o", "rule", "show")
	if code != 0 {
		failures = append(failures, "не удалось прочитать ip rule при откате")
	} else {
		wanted := map[string]int{}
		for _, args := range s.rules {
			wanted[strings.Join(args, " ")]++
		}
		for _, line := range strings.Split(out, "\n") {
			args, ok := resourceRule(line, resources)
			if !ok {
				continue
			}
			key := strings.Join(args, " ")
			if wanted[key] > 0 {
				wanted[key]--
				continue
			}
			exec("ip", append([]string{"-4", "rule", "del"}, args...)...)
		}
		for _, args := range s.rules {
			key := strings.Join(args, " ")
			if wanted[key] > 0 {
				exec("ip", append([]string{"-4", "rule", "add"}, args...)...)
				wanted[key]--
			}
		}
	}
	script := "table inet vpnguard\ndelete table inet vpnguard\n" + s.nft
	if s.ingress != nil {
		script += "\nadd table inet " + ingressGuardTable + "\ndelete table inet " + ingressGuardTable + "\n" + *s.ingress
	}
	previousEpoch := zapretEpoch.Swap(nil)
	if out, code := S.Run(20*time.Second, script, "nft", "-f", "-"); code != 0 {
		zapretEpoch.Store(previousEpoch)
		failures = append(failures, "nft: "+out)
	} else {
		zapretEpoch.Store(&zapretCounterEpoch{})
		observedRules.Store(nil)
		appliedDNS.Store(nil)
		if flows != nil {
			report, err := flows.finish()
			if err != nil {
				failures = append(failures, err.Error())
			} else {
				lastFlowChange = report
			}
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("откат: %s", strings.Join(failures, "; "))
	}
	return nil
}
