package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var appliedKernelDigest string

type kernelRuleView struct {
	Revision string         `json:"revision"`
	Observed time.Time      `json:"observed"`
	Rules    map[string]int `json:"rules"`
}

var observedRules atomic.Pointer[kernelRuleView]

func kernelDigest(script string) (string, *kernelRuleView, error) {
	out, code := run("nft", "-j", "-s", "-n", "list", "table", "inet", "vpnguard")
	if code != 0 {
		return "", nil, fmt.Errorf("чтение активной таблицы nft: %s", strings.TrimSpace(out))
	}
	var listing struct{ NFTables []map[string]map[string]any }
	if err := json.Unmarshal([]byte(out), &listing); err != nil {
		return "", nil, err
	}
	revision := trialMarker.FindStringSubmatch(script)
	if len(revision) != 2 {
		return "", nil, fmt.Errorf("нет версии скомпилированной политики")
	}
	view := &kernelRuleView{Revision: revision[1], Observed: time.Now().UTC(), Rules: map[string]int{}}
	found := false
	var policy []map[string]map[string]any
	for _, obj := range listing.NFTables {
		if _, meta := obj["metainfo"]; meta {
			continue
		}
		for kind, data := range obj {
			delete(data, "handle")
			if kind == "rule" && (data["chain"] == "classify" || data["chain"] == "client_policy") {
				if tag, ok := data["comment"].(string); ok {
					view.Rules[tag]++
				}
			}
			if kind == "chain" && data["name"] == "vg_policy_"+revision[1] {
				found = true
			}
			if kind == "set" {
				flags, _ := data["flags"].([]any)
				if slices.Contains(flags, any("dynamic")) {
					delete(data, "elem")
				}
			}
		}
		policy = append(policy, obj)
	}
	if !found {
		return "", nil, fmt.Errorf("версия политики в ядре отличается от плана")
	}
	if len(policy) == 0 {
		return "", nil, fmt.Errorf("ядро вернуло пустую таблицу nft")
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return "", nil, err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), view, nil
}

// Repair only absent or duplicated selectors. Direct and zapret share priority 1200.
func missingRouteCommands(plan compiledRoutes, rules, routes string) ([][]string, error) {
	var changes [][]string
	for _, cmd := range plan.ipCommands() {
		if cmd[0] == "rule" && cmd[1] == "add" {
			pref, err := strconv.Atoi(cmd[7])
			mark, mask, ok := parseFWMark(cmd[3])
			if err != nil || !ok {
				return nil, fmt.Errorf("некорректный селектор: %v", cmd)
			}
			resource := routeResource{Priority: pref, Mark: mark, Mask: mask, Table: cmd[5]}
			count := 0
			for _, line := range strings.Split(rules, "\n") {
				if _, found := resourceRule(line, []routeResource{resource}); found {
					count++
				}
			}
			if count == 0 {
				changes = append(changes, cmd)
			}
			for i := 1; i < count; i++ {
				del := slices.Clone(cmd)
				del[1] = "del"
				changes = append(changes, del)
			}
		} else if cmd[0] == "route" && cmd[1] == "replace" {
			count := 0
			good := false
			for _, line := range strings.Split(routes, "\n") {
				f := strings.Fields(line)
				if len(f) == 0 || f[0] != "default" || !hasRouteField(f, "table", cmd[6]) {
					continue
				}
				count++
				good = hasRouteField(f, "dev", cmd[4]) && !slices.Contains(f, "via") && !slices.Contains(f, "linkdown") && !slices.Contains(f, "nexthop")
			}
			if count > 1 {
				return nil, fmt.Errorf("несколько основных маршрутов в таблице %s", cmd[6])
			}
			if !good {
				changes = append(changes, cmd)
			}
		}
	}
	// Populate an absent private table before installing its selector.
	slices.SortStableFunc(changes, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	return changes, nil
}

func verifyRouteSelectors(plan compiledRoutes, rules, routes string) error {
	changes, err := missingRouteCommands(plan, rules, routes)
	if err != nil {
		return err
	}
	if len(changes) != 0 {
		return fmt.Errorf("ядро не подтвердило маршрут: ip %v", changes[0])
	}
	return nil
}

func hasRouteField(fields []string, name, value string) bool {
	for i := 1; i < len(fields); i++ {
		if fields[i-1] == name && fields[i] == value {
			return true
		}
	}
	return false
}

func checkLivePlan(plan compiledRoutes) error {
	rules, routes, err := readIPv4Routing()
	if err != nil {
		return err
	}
	return verifyRouteSelectors(plan, rules, routes)
}

// Verify the last accepted plan without re-resolving DNS or changing rule
// order. Repair later through the ordinary journalled transaction.
func routeDrift() bool {
	if !liveKernel() || routesStarting.Load() || !applyMu.TryLock() {
		return false
	}
	defer applyMu.Unlock()
	if applied == "" || appliedKernelDigest == "" {
		return false
	}
	var commands [][]string
	digest, view, err := kernelDigest(applied)
	if err != nil || digest != appliedKernelDigest || json.Unmarshal([]byte(appliedIP), &commands) != nil ||
		checkLivePlan(compiledRoutes{beforeNFT: commands}) != nil {
		observedRules.Store(nil)
		return true
	}
	observedRules.Store(view)
	return false
}
