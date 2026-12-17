package main

import (
	"context"
	"strconv"
	"strings"
	"time"

	"vpnguard/internal/command"
)

// Reservations include inactive exits. A matching selector does not prove who
// installed it. Never export user-defined owner IDs or kernel output.
type coreRouteReport struct {
	Source           string            `json:"source"`
	Resources        []coreReservation `json:"resources"`
	UnmatchedRules   *int              `json:"unmatchedRules"`
	OverlappingMarks *int              `json:"overlappingMarks"`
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
	return summarizeCoreRoutes(entries, saved, read("rule", "show"), read("route", "show", "table", "all"))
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
		for i := 1; i+1 < len(f); i++ {
			if f[i] != "fwmark" {
				continue
			}
			mark, mask, ok := parseFWMark(f[i+1])
			if !ok {
				report.OverlappingMarks = nil
				break
			}
			for _, res := range entries {
				if report.OverlappingMarks != nil && (mark^res.Mark)&mask&res.Mask == 0 {
					*report.OverlappingMarks++
					break
				}
			}
			break
		}
	}
	return report
}
