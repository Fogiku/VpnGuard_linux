package main

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"vpnguard/internal/command"
)

// Reservations include inactive exits. A matching selector does not prove who
// installed it. Never export user-defined owner IDs or kernel output.
type coreRouteReport struct {
	MarkRules          []coreMarkRule    `json:"markRules"`
	MarkRulesTruncated bool              `json:"markRulesTruncated"`
	StandardRules      *int              `json:"standardRules"`
	ModuleEnabled      map[string]bool   `json:"moduleEnabled,omitempty"`
	Source             string            `json:"source"`
	Resources          []coreReservation `json:"resources"`
	UnmatchedRules     *int              `json:"unmatchedRules"`
	OverlappingMarks   *int              `json:"overlappingMarks"`
}

type coreReservation struct {
	routeResource
	MatchingRules   *int `json:"matchingRules"`
	DedicatedRoutes *int `json:"dedicatedRoutes"`
}

func collectCoreRouting(ctx context.Context) *coreRouteReport {
	entries, saved, err := loadRouteAssignments()
	if err != nil || validateRouteResources(entries) != nil {
		return nil
	}
	read := func(args ...string) *string {
		output, _, code := command.Run(ctx, 3*time.Second, "", "ip",
			append([]string{"-4", "-N", "-o"}, args...), true, nil)
		if code != 0 || len(output) > 4<<20 {
			return nil
		}
		return &output
	}
	report := summarizeCoreRoutes(entries, saved, read("rule", "show"), read("route", "show", "table", "all"))
	report.ModuleEnabled = map[string]bool{"awg": familyEnabled("awg"), "meduza": cfgBool("meduza.enabled", true), "zapret": cfgBool("zapret.enabled", true)}
	return report
}

func summarizeCoreRoutes(entries []routeResource, saved bool, rules, routes *string) *coreRouteReport {
	if validateRouteResources(entries) != nil {
		return nil
	}
	report := &coreRouteReport{Source: "fallback"}
	if saved {
		report.Source = "registry"
	}
	legacy := len(legacyRouteResources())
	dedicated := make(map[string]*int)
	for i, res := range entries {
		if i >= legacy {
			res.Owner = "vpn-" + strconv.Itoa(i-legacy+1)
		}
		item := coreReservation{routeResource: res}
		if res.Table != "" && res.Table != "main" && routes != nil {
			item.DedicatedRoutes = new(int)
			dedicated[res.Table] = item.DedicatedRoutes
		}
		if rules != nil && res.Priority != 0 {
			item.MatchingRules = new(int)
		}
		report.Resources = append(report.Resources, item)
	}
	if routes != nil {
		for line := range strings.SplitSeq(*routes, "\n") {
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "table" {
					if count := dedicated[fields[i+1]]; count != nil {
						*count++
					}
					break
				}
			}
		}
	}
	if rules == nil {
		return report
	}
	report.UnmatchedRules, report.OverlappingMarks = new(int), new(int)
	report.StandardRules = new(int)
	report.MarkRules = []coreMarkRule{}
	for line := range strings.SplitSeq(*rules, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if _, ok := resourceRule(line, entries); ok {
			mark, _, _ := parseFWMark(f[4])
			for _, r := range report.Resources {
				if r.Mark == mark {
					*r.MatchingRules++
					break
				}
			}
			continue
		}
		*report.UnmatchedRules++
		if len(f) == 5 && f[1] == "from" && f[2] == "all" && f[3] == "lookup" {
			switch f[0] + f[4] {
			case "0:255", "0:local", "32766:254", "32766:main", "32767:253", "32767:default":
				*report.StandardRules++
			}
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] != "fwmark" {
				continue
			}
			mark, mask, ok := parseFWMark(f[i+1])
			if !ok {
				report.OverlappingMarks = nil
				break
			}
			report.recordMarkRule(f, mark, mask)
			break
		}
	}
	return report
}

// Keep v1's count of intersecting positive bit patterns. Negation can apply
// to an entire rule, so a pattern alone cannot predict a packet's path.
type coreMarkRule struct {
	Priority      *uint32  `json:"priority"`
	Mark          uint32   `json:"mark"`
	Mask          uint32   `json:"mask"`
	Negated       bool     `json:"negated"`
	SimpleLookup  bool     `json:"simpleLookup"`
	Action        string   `json:"action"`
	TableClass    string   `json:"tableClass,omitempty"`
	PatternOwners []string `json:"patternOwners"`
}

func (report *coreRouteReport) recordMarkRule(fields []string, mark, mask uint32) {
	rule := coreMarkRule{Mark: mark, Mask: mask, Action: "other", Negated: slices.Contains(fields, "not"), PatternOwners: []string{}}
	if p, err := strconv.ParseUint(strings.TrimSuffix(fields[0], ":"), 10, 32); err == nil {
		rule.Priority = new(uint32(p))
	}
	rule.SimpleLookup = len(fields) == 7 && fields[1] == "from" && fields[2] == "all" && fields[3] == "fwmark" && fields[5] == "lookup"
	for i, field := range fields {
		switch field {
		case "lookup", "table":
			if i+1 >= len(fields) {
				continue
			}
			rule.Action = "lookup"
			switch fields[i+1] {
			case "local", "255":
				rule.TableClass = "local"
			case "main", "254":
				rule.TableClass = "main"
			case "default", "253":
				rule.TableClass = "default"
			default:
				rule.TableClass = "other"
				for _, res := range report.Resources {
					if fields[i+1] == res.Table {
						rule.TableClass = "reserved"
						break
					}
				}
			}
		case "blackhole", "unreachable", "prohibit", "goto":
			rule.Action = field
		}
	}
	for _, res := range report.Resources {
		if (mark^res.Mark)&mask&res.Mask == 0 {
			rule.PatternOwners = append(rule.PatternOwners, res.Owner)
		}
	}
	if len(rule.PatternOwners) > 0 && report.OverlappingMarks != nil {
		*report.OverlappingMarks++
	}
	if len(report.MarkRules) < 16 {
		report.MarkRules = append(report.MarkRules, rule)
	} else {
		report.MarkRulesTruncated = true
	}
}
