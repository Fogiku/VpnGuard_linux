package linux

import (
	"fmt"
	"strings"

	"vpnguard/internal/netapi"
)

// Operations are derived only from the trusted lab topology. The same
// ordered list is used for staging, read-back and reverse compensation.
type routeOp struct {
	Family, Kind, Table, Args, Listing string
}

func operations(features netapi.Features) []routeOp {
	var ops []routeOp
	for _, f := range []string{"4", "6"} {
		if f == "4" && features&netapi.IPv4 == 0 || f == "6" && features&netapi.IPv6 == 0 {
			continue
		}
		for i, dev := range []string{"vgouta", "vgoutb"} {
			table := fmt.Sprint(i + 101)
			gw := fmt.Sprintf("10.%d.0.2", 3+i)
			suffix := ""
			if f == "6" {
				gw = fmt.Sprintf("fd00:%d::2", 3+i)
				suffix = " metric 1024 pref medium"
			}
			path := "default via " + gw + " dev " + dev + " table " + table
			ops = append(ops, routeOp{f, "route", table, path, path + suffix},
				routeOp{f, "rule", table, "pref " + table + " fwmark " + table + " lookup " + table, fmt.Sprintf("%s: from all fwmark 0x%x lookup %s", table, i+101, table)})
		}
	}
	return ops
}

// Only kernel baseline rules and the exact managed prefix are allowed in
// this disposable namespace. Never adopt an extra selector, route or duplicate.
func routePrefix(ops []routeOp, listings map[string]string) (int, error) {
	seen := make([]bool, len(ops))
	for key, listing := range listings {
		for _, line := range strings.Split(listing, "\n") {
			fields := strings.Fields(line)
			line = strings.Join(fields, " ")
			if line == "" {
				continue
			}
			if strings.HasSuffix(key, "route") {
				if !strings.Contains(" "+line+" ", " table 101 ") && !strings.Contains(" "+line+" ", " table 102 ") {
					continue
				}
			} else if line == "0: from all lookup local" || line == "32766: from all lookup main" || line == "32767: from all lookup default" {
				continue
			}
			found := false
			for i, o := range ops {
				if key == o.Family+o.Kind && line == o.Listing && !seen[i] {
					seen[i] = true
					found = true
					break
				}
			}
			if !found {
				return 0, fmt.Errorf("%w: unexpected %s %.175s", netapi.ErrConflict, key, line)
			}
		}
	}
	n := 0
	for i, ok := range seen {
		if ok {
			if i != n {
				return 0, netapi.ErrConflict
			}
			n++
		}
	}
	return n, nil
}
