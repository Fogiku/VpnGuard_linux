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
	OtherRules          []coreUnmarkedRule `json:"otherRules"`
	OtherRulesTruncated bool               `json:"otherRulesTruncated"`
	MarkRules           []coreMarkRule     `json:"markRules"`
	MarkRulesTruncated  bool               `json:"markRulesTruncated"`
	StandardRules       *int               `json:"standardRules"`
	ModuleEnabled       map[string]bool    `json:"moduleEnabled,omitempty"`
	Source              string             `json:"source"`
	Resources           []coreReservation  `json:"resources"`
	UnmatchedRules      *int               `json:"unmatchedRules"`
	OverlappingMarks    *int               `json:"overlappingMarks"`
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
	report.checkMarkPaths(ctx)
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
	report.OtherRules = []coreUnmarkedRule{}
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
				continue
			}
		}
		if !slices.Contains(f, "fwmark") {
			if len(report.OtherRules) < 16 {
				report.OtherRules = append(report.OtherRules, report.ruleDetails(f))
			} else {
				report.OtherRulesTruncated = true
			}
			continue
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
	coreUnmarkedRule
	Mark          uint32         `json:"mark"`
	Mask          uint32         `json:"mask"`
	SimpleLookup  bool           `json:"simpleLookup"`
	PatternOwners []string       `json:"patternOwners"`
	Check         *coreMarkCheck `json:"check,omitempty"`
}

type coreUnmarkedRule struct {
	Priority             *uint32 `json:"priority"`
	Negated              bool    `json:"negated"`
	Action               string  `json:"action"`
	TableClass           string  `json:"tableClass,omitempty"`
	SuppressPrefixLength *uint8  `json:"suppressPrefixLength,omitempty"`
	tableID              uint32  // local comparison only
}

func (report *coreRouteReport) tableClass(table uint32) string {
	switch table {
	case 255:
		return "local"
	case 254:
		return "main"
	case 253:
		return "default"
	}
	for _, res := range report.Resources {
		if res.Table == strconv.FormatUint(uint64(table), 10) {
			return "reserved"
		}
	}
	return "other"
}

func coreTableID(s string) uint32 {
	switch s {
	case "main":
		return 254
	case "local":
		return 255
	case "default":
		return 253
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func (report *coreRouteReport) ruleDetails(fields []string) coreUnmarkedRule {
	rule := coreUnmarkedRule{Action: "other", Negated: slices.Contains(fields, "not")}
	if p, err := strconv.ParseUint(strings.TrimSuffix(fields[0], ":"), 10, 32); err == nil {
		rule.Priority = new(uint32(p))
	}
	for i, field := range fields {
		switch field {
		case "lookup", "table":
			if i+1 < len(fields) {
				rule.Action = "lookup"
				rule.tableID = coreTableID(fields[i+1])
				rule.TableClass = report.tableClass(rule.tableID)
			}
		case "suppress_prefixlength":
			if i+1 < len(fields) {
				if n, err := strconv.ParseUint(fields[i+1], 10, 8); err == nil && n <= 32 {
					rule.SuppressPrefixLength = new(uint8(n))
				}
			}
		case "blackhole", "unreachable", "prohibit", "goto":
			rule.Action = field
		}
	}
	return rule
}

func (report *coreRouteReport) recordMarkRule(fields []string, mark, mask uint32) {
	rule := coreMarkRule{coreUnmarkedRule: report.ruleDetails(fields), Mark: mark, Mask: mask, PatternOwners: []string{}}
	rule.SimpleLookup = len(fields) == 7 && fields[1] == "from" && fields[2] == "all" && fields[3] == "fwmark" && fields[5] == "lookup"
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
