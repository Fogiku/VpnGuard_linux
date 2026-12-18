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

func collectCoreRouting(ctx context.Context) (*coreRouteReport, *coreIPv6Rules) {
	read := func(family string, args ...string) *string {
		output, _, code := command.Run(ctx, 3*time.Second, "", "ip",
			append([]string{family, "-N", "-o"}, args...), true, nil)
		if code != 0 || len(output) > 4<<20 {
			return nil
		}
		return &output
	}
	var ipv6 *coreIPv6Rules
	if rules := read("-6", "rule", "show"); rules != nil {
		ipv6 = summarizeIPv6Rules(*rules)
	}
	entries, saved, err := loadRouteAssignments()
	if err != nil || validateRouteResources(entries) != nil {
		return nil, ipv6
	}
	report := summarizeCoreRoutes(entries, saved, read("-4", "rule", "show"), read("-4", "route", "show", "table", "all"))
	report.checkMarkPaths(ctx)
	report.ModuleEnabled = map[string]bool{"awg": familyEnabled("awg"), "meduza": cfgBool("meduza.enabled", true), "zapret": cfgBool("zapret.enabled", true)}
	return report, ipv6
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
	// Only track explicit table numbers. Plain defaults in main do not
	// demonstrate that an external policy table has a usable route.
	externalDefaults := make(map[uint32]bool)
	if routes != nil {
		for line := range strings.SplitSeq(*routes, "\n") {
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "table" {
					if fields[0] == "default" || fields[0] == "0.0.0.0/0" {
						externalDefaults[coreTableID(fields[i+1])] = true
					}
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
	refs := tableRefs{}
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
				rule := ruleDetails(f, 32, report.Resources)
				refs.set(&rule)
				report.OtherRules = append(report.OtherRules, rule)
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
			report.recordMarkRule(f, mark, mask, refs)
			break
		}
	}
	if routes != nil {
		for i := range report.MarkRules {
			rule := &report.MarkRules[i]
			if rule.TableRef != 0 {
				rule.TableDefaultSeen = new(externalDefaults[rule.tableID])
			}
		}
	}
	return report
}

// Keep v1's count of intersecting positive bit patterns. Negation can apply
// to an entire rule, so a pattern alone cannot predict a packet's path.
type coreMarkRule struct {
	coreUnmarkedRule
	Mark             uint32         `json:"mark"`
	Mask             uint32         `json:"mask"`
	SimpleLookup     bool           `json:"simpleLookup"`
	TableDefaultSeen *bool          `json:"tableDefaultSeen,omitempty"`
	EarlierLookups   []int          `json:"earlierLookups,omitempty"`
	PatternOwners    []string       `json:"patternOwners"`
	Check            *coreMarkCheck `json:"check,omitempty"`
}

type coreUnmarkedRule struct {
	Priority             *uint32 `json:"priority"`
	Negated              bool    `json:"negated"`
	Action               string  `json:"action"`
	TableClass           string  `json:"tableClass,omitempty"`
	SuppressPrefixLength *uint8  `json:"suppressPrefixLength,omitempty"`
	TableRef             int     `json:"tableRef,omitempty"`
	tableID              uint32  // local comparison only
}

func coreTableClass(table uint32, resources []coreReservation) string {
	switch table {
	case 255:
		return "local"
	case 254:
		return "main"
	case 253:
		return "default"
	}
	for _, res := range resources {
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

func ruleDetails(fields []string, prefixBits uint64, resources []coreReservation) coreUnmarkedRule {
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
				rule.TableClass = coreTableClass(rule.tableID, resources)
			}
		case "suppress_prefixlength":
			if i+1 < len(fields) {
				if n, err := strconv.ParseUint(fields[i+1], 10, 8); err == nil && n <= prefixBits {
					rule.SuppressPrefixLength = new(uint8(n))
				}
			}
		case "blackhole", "unreachable", "prohibit", "goto":
			rule.Action = field
		}
	}
	return rule
}

func (report *coreRouteReport) recordMarkRule(fields []string, mark, mask uint32, refs tableRefs) {
	rule := coreMarkRule{coreUnmarkedRule: ruleDetails(fields, 32, report.Resources), Mark: mark, Mask: mask, PatternOwners: []string{}}
	rule.SimpleLookup = len(fields) == 7 && fields[1] == "from" && fields[2] == "all" && fields[3] == "fwmark" && fields[5] == "lookup"
	for _, res := range report.Resources {
		if (mark^res.Mark)&mask&res.Mask == 0 {
			rule.PatternOwners = append(rule.PatternOwners, res.Owner)
			// Only count selectors already seen in the ordered output of ip rule.
			if rule.SimpleLookup && rule.Priority != nil && rule.Mask == 0xffffffff &&
				res.MatchingRules != nil && *res.MatchingRules > 0 && uint32(res.Priority) < *rule.Priority {
				rule.EarlierLookups = append(rule.EarlierLookups, res.Priority)
			}
		}
	}
	if len(rule.PatternOwners) > 0 && report.OverlappingMarks != nil {
		*report.OverlappingMarks++
	}
	if len(report.MarkRules) < 16 {
		refs.set(&rule.coreUnmarkedRule)
		report.MarkRules = append(report.MarkRules, rule)
	} else {
		report.MarkRulesTruncated = true
	}
}

// Opaque identifiers are local to a single family and snapshot.
type tableRefs map[uint32]int

func (refs tableRefs) set(rule *coreUnmarkedRule) {
	if rule.tableID == 0 || rule.TableClass != "other" {
		return
	}
	if refs[rule.tableID] == 0 {
		refs[rule.tableID] = len(refs) + 1
	}
	rule.TableRef = refs[rule.tableID]
}

// IPv6 has its own policy database. IPv4 resource ownership doesn't apply.
type coreIPv6Rules struct {
	Rules     []coreIPv6Rule `json:"rules"`
	Truncated bool           `json:"truncated"`
}
type coreIPv6Rule struct {
	coreUnmarkedRule
	HasMark        bool     `json:"hasMark"`
	EarlierLookups []uint32 `json:"earlierLookups,omitempty"`
	mark, mask     uint32
	simple         bool
}

func summarizeIPv6Rules(rules string) *coreIPv6Rules {
	report := &coreIPv6Rules{Rules: []coreIPv6Rule{}}
	refs := tableRefs{}
	for line := range strings.SplitSeq(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(report.Rules) >= 16 {
			report.Truncated = true
			break
		}
		rule := ruleDetails(fields, 128, nil)
		refs.set(&rule)
		item := coreIPv6Rule{coreUnmarkedRule: rule, HasMark: slices.Contains(fields, "fwmark")}
		// Match only positive, unconstrained lookups in this family. No IPv4
		// ownership inference, export of marks, or claims about a winning FIB.
		if len(fields) == 7 && fields[1] == "from" && fields[2] == "all" && fields[3] == "fwmark" && fields[5] == "lookup" && rule.Priority != nil {
			item.mark, item.mask, item.simple = parseFWMark(fields[4])
			for _, prior := range report.Rules {
				if item.simple && prior.simple && *prior.Priority < *item.Priority && (item.mark^prior.mark)&item.mask&prior.mask == 0 {
					item.EarlierLookups = append(item.EarlierLookups, *prior.Priority)
				}
			}
		}
		report.Rules = append(report.Rules, item)
	}
	return report
}
