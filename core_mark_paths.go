package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"vpnguard/internal/command"
)

// Evidence for local routing only. The kernel's answer doesn't identify the
// rule that won, or prove that a forwarded packet traversed this interface.
type coreMarkCheck struct {
	Rechecked          bool             `json:"rechecked,omitempty"`
	EarlierSocketsSeen *int             `json:"earlierSocketsSeen,omitempty"`
	PairTargets        []*coreFIBResult `json:"pairTargets,omitempty"`
	Control            *coreFIBResult   `json:"control"`
	SocketsSeen        *int             `json:"socketsSeen"`
	MeduzaProcessSeen  bool             `json:"meduzaProcessSeen,omitempty"`
	Socket             *coreFIBResult   `json:"socket"`
	Sample             *socketEvidence  `json:"sample,omitempty"`
}

type socketEvidence struct {
	Eligible             int `json:"eligible"`
	Attempted            int `json:"attempted"`
	SameTable            int `json:"sameTable"`
	DifferentTable       int `json:"differentTable"`
	MeduzaSamples        int `json:"meduzaSamples"`
	MeduzaDifferentTable int `json:"meduzaDifferentTable"`
}

type coreFIBResult struct {
	TableClass   string `json:"tableClass"`
	SameTable    bool   `json:"sameTable"`
	DefaultRoute bool   `json:"defaultRoute"`
}

// Never serialize the raw socket parameters.
type coreSocketTuple struct {
	args   []string
	meduza bool
}
type coreSockets struct {
	count    int
	meduza   bool
	eligible int
	tuples   []coreSocketTuple
}

func markedSockets(output string, mark uint32) coreSockets {
	var sample coreSockets
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 || (fields[0] != "tcp" && fields[0] != "udp") {
			continue
		}
		uid := uint64(0) // ss omits uid for root
		matched := false
		for _, field := range fields[6:] {
			if value, ok := strings.CutPrefix(field, "fwmark:"); ok {
				n, err := strconv.ParseUint(value, 0, 32)
				matched = err == nil && uint32(n) == mark
			}
			if value, ok := strings.CutPrefix(field, "uid:"); ok {
				n, err := strconv.ParseUint(value, 10, 32)
				if err != nil {
					matched = false
					break
				}
				uid = n
			}
		}
		if !matched {
			continue
		}
		sample.count++
		meduza := strings.Contains(line, `("meduzavpnd",pid=`)
		sample.meduza = sample.meduza || meduza
		if fields[1] != "ESTAB" {
			continue
		}
		local, err1 := netip.ParseAddrPort(fields[4])
		peer, err2 := netip.ParseAddrPort(fields[5])
		if err1 != nil || err2 != nil || !local.Addr().Is4() || !peer.Addr().Is4() ||
			!local.Addr().IsGlobalUnicast() || !peer.Addr().IsGlobalUnicast() || local.Port() == 0 || peer.Port() == 0 {
			continue
		}
		sample.eligible++
		if len(sample.tuples) >= 6 {
			continue
		}
		// Minimal installations may have no /etc/protocols.
		proto := "6"
		if fields[0] == "udp" {
			proto = "17"
		}
		args := []string{peer.Addr().String(), "from", local.Addr().String(), "uid", strconv.FormatUint(uid, 10),
			"ipproto", proto, "sport", strconv.Itoa(int(local.Port())), "dport", strconv.Itoa(int(peer.Port()))}
		sample.tuples = append(sample.tuples, coreSocketTuple{args, meduza})
	}
	return sample
}

func (report *coreRouteReport) fibResult(output string, expected uint32) *coreFIBResult {
	var rows []struct {
		Table json.RawMessage `json:"table"`
		Type  json.RawMessage `json:"type"`
		Dst   string          `json:"dst"`
	}
	if json.Unmarshal([]byte(output), &rows) != nil || len(rows) != 1 || rows[0].Dst == "" || expected == 0 {
		return nil
	}
	kind := strings.Trim(string(rows[0].Type), `"`)
	if kind != "1" && kind != "unicast" {
		return nil
	}
	id := coreTableID(strings.Trim(string(rows[0].Table), `"`))
	if id == 0 {
		return nil
	}
	return &coreFIBResult{TableClass: coreTableClass(id, report.Resources), SameTable: id == expected, DefaultRoute: rows[0].Dst == "default" || rows[0].Dst == "0.0.0.0/0"}
}

func (c *coreMarkCheck) checkSockets(ctx context.Context, sample coreSockets, lookup func([]string) *coreFIBResult) {
	c.SocketsSeen = &sample.count
	c.MeduzaProcessSeen = sample.meduza
	e := &socketEvidence{Eligible: sample.eligible}
	c.Sample = e
	for i, tuple := range sample.tuples {
		if ctx.Err() != nil {
			break
		}
		result := lookup(tuple.args)
		e.Attempted++
		if i == 0 {
			c.Socket = result
		} // Preserve the v1 first-socket field.
		if tuple.meduza {
			e.MeduzaSamples++
		}
		if result == nil {
			continue
		}
		if result.SameTable {
			e.SameTable++
		} else {
			e.DifferentTable++
			if tuple.meduza {
				e.MeduzaDifferentTable++
			}
		}
	}
}

func (report *coreRouteReport) checkMarkPaths(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	collect := func(name string, args ...string) (string, bool) {
		data, _, code := command.Run(ctx, time.Second, "", name, args, true, nil)
		if code != 0 || len(data) > 4<<20 {
			return "", false
		}
		return data, true
	}
	readSockets := func() (string, bool) {
		return collect("ss", "-H", "-4", "-n", "-t", "-u", "-a", "-e", "-p", "-O")
	}
	var retry *string
	retried := false
	var sockets string
	var readable bool
	count := 0
	for i := range report.MarkRules {
		r := &report.MarkRules[i]
		if len(r.PatternOwners) == 0 || !r.SimpleLookup || r.Negated || r.Mask != 0xffffffff || r.tableID == 0 || r.Mark == 0 {
			continue
		}
		if count == 6 || ctx.Err() != nil {
			break
		}
		if count == 0 {
			sockets, readable = readSockets()
		}
		count++
		lookup := func(tuple []string) *coreFIBResult {
			args := append([]string{"-j", "-4", "-N", "-details", "route", "get", "fibmatch"}, tuple...)
			args = append(args, "mark", strconv.FormatUint(uint64(r.Mark), 10))
			data, ok := collect("ip", args...)
			if !ok {
				return nil
			}
			return report.fibResult(data, r.tableID)
		}
		r.Check = &coreMarkCheck{Control: lookup([]string{"198.51.100.23"})}
		if readable {
			sample := markedSockets(sockets, r.Mark)
			if sample.eligible == 0 && r.Check.Control != nil && !r.Check.Control.SameTable && ctx.Err() == nil {
				// A short-lived socket may have been absent from the first dump.
				// At most one extra ss invocation per report, within the same budget.
				if !retried {
					retried = true
					select {
					case <-ctx.Done():
						return
					case <-time.After(300 * time.Millisecond):
					}
					if raw, ok := readSockets(); ok {
						retry = &raw
					}
				}
				if retry != nil {
					first := sample.count
					r.Check.EarlierSocketsSeen = &first
					r.Check.Rechecked = true
					sample = markedSockets(*retry, r.Mark)
				}
			}
			r.Check.checkSockets(ctx, sample, lookup)
		}
		// Local FIB lookups only. The first targets in the paired browser
		// experiment can have more-specific routes than the documentation IP.
		if len(r.EarlierLookups) > 0 && ctx.Err() == nil {
			r.Check.PairTargets = []*coreFIBResult{lookup([]string{"1.1.1.1"}), lookup([]string{"1.0.0.1"})}
		}
	}
}
