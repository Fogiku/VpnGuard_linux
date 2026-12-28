// Package linuxflow parses bounded stdout snapshots supplied by a trusted
// Linux collector. It opens no sockets, invokes no commands and applies no
// routes. Callers must establish namespace, scope and snapshot provenance.
package linuxflow

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"vpnguard/contracts/classification"
)

var ErrSnapshot = errors.New("invalid or ambiguous Linux flow snapshot")

type Entry struct {
	Tuple             classification.Tuple
	ID, Mark, Timeout uint32
}

func number(s string, bits int) (uint64, bool) {
	n, e := strconv.ParseUint(s, 10, bits)
	return n, e == nil && strconv.FormatUint(n, 10) == s
}

func address(s string, family string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == "" && ((family == "ipv4") == a.Is4())
}

func tuple(fields []string, family, proto string) (classification.Tuple, bool) {
	var zero classification.Tuple
	if len(fields) < 4 {
		return zero, false
	}
	for i, k := range []string{"src=", "dst=", "sport=", "dport="} {
		if !strings.HasPrefix(fields[i], k) {
			return zero, false
		}
	}
	src, a := address(fields[0][4:], family)
	dst, b := address(fields[1][4:], family)
	sp, c := number(fields[2][6:], 16)
	dp, d := number(fields[3][6:], 16)
	if !a || !b || !c || !d || sp == 0 || dp == 0 {
		return zero, false
	}
	return classification.Tuple{Source: netip.AddrPortFrom(src, uint16(sp)), Destination: netip.AddrPortFrom(dst, uint16(dp)), Protocol: proto}, true
}

func stripCounters(fields []string) ([]string, bool) {
	if len(fields) > 0 && strings.HasPrefix(fields[0], "packets=") {
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "bytes=") {
			return nil, false
		}
		_, a := number(fields[0][8:], 64)
		_, b := number(fields[1][6:], 64)
		return fields[2:], a && b
	}
	return fields, true
}

// Parse an established, assured entry in conntrack -L -o extended,id format.
// The second tuple can be translated by NAT and cannot identify the client.
func entry(line string, zone uint16) (Entry, bool) {
	var zero Entry
	f := strings.Fields(line)
	if len(f) < 16 || !(f[0] == "ipv4" && f[1] == "2" || f[0] == "ipv6" && f[1] == "10") {
		return zero, false
	}
	family, proto := f[0], f[2]
	timeout, ok := number(f[4], 32)
	if !ok || timeout == 0 {
		return zero, false
	}
	switch {
	case proto == "tcp" && f[3] == "6" && f[5] == "ESTABLISHED":
		f = f[6:]
	case proto == "udp" && f[3] == "17":
		f = f[5:]
	default:
		return zero, false
	}
	t, ok := tuple(f, family, proto)
	if !ok {
		return zero, false
	}
	f, ok = stripCounters(f[4:])
	if !ok {
		return zero, false
	}
	if _, ok := tuple(f, family, proto); !ok {
		return zero, false
	}
	f, ok = stripCounters(f[4:])
	if !ok {
		return zero, false
	}
	seen := map[string]bool{}
	e := Entry{Tuple: t, Timeout: uint32(timeout)}
	for _, part := range f {
		key, value, found := strings.Cut(part, "=")
		if seen[key] {
			return zero, false
		}
		seen[key] = true
		if part == "[ASSURED]" {
			continue
		}
		n, valid := number(value, 32)
		if !found || !valid {
			return zero, false
		}
		switch key {
		case "zone":
			if n != uint64(zone) {
				return zero, false
			}
		case "id":
			e.ID = uint32(n)
		case "mark":
			e.Mark = uint32(n)
		case "use":
		default:
			return zero, false
		}
	}
	return e, e.ID != 0 && e.Mark != 0 && seen["[ASSURED]"] && (zone == 0 || seen["zone"])
}

// Conntrack requires one complete filtered zone snapshot. A malformed or
// ambiguous entry invalidates the batch including all preceding records.
func Conntrack(raw string, zone uint16) ([]Entry, error) {
	if len(raw) > 2<<20 || raw != "" && !strings.HasSuffix(raw, "\n") {
		return nil, ErrSnapshot
	}
	var rows []Entry
	ids := map[uint32]bool{}
	keys := map[classification.Tuple]bool{}
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		if raw == "" {
			break
		}
		if len(line) > 2048 || len(rows) >= 4096 {
			return nil, ErrSnapshot
		}
		row, ok := entry(line, zone)
		if !ok || ids[row.ID] || keys[row.Tuple] {
			return nil, ErrSnapshot
		}
		ids[row.ID], keys[row.Tuple] = true, true
		rows = append(rows, row)
	}
	return rows, nil
}
