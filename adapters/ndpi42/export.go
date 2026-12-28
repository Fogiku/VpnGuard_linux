// Package ndpi42 normalizes ndpiReader 4.2 CSV without guessing, retaining
// hostnames, or accepting authorization information from the export.
package ndpi42

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"vpnguard/contracts/classification"
)

var (
	ErrExport    = errors.New("invalid or ambiguous classification export")
	labelPattern = regexp.MustCompile("^[A-Za-z0-9_.-]{1,96}$")
	stampPattern = regexp.MustCompile("^[0-9]{1,12}[.][0-9]{3}$")
)

// Capture must come from the trusted runner, independently of CSV content.
type Capture struct {
	Producer, Ingress, Version string
	GuessDisabled              bool
	StartMS, EndMS             int64
}

func timestamp(s string) int64 {
	if !stampPattern.MatchString(s) {
		return -1
	}
	seconds, ms, _ := strings.Cut(s, ".")
	sec, _ := strconv.ParseInt(seconds, 10, 64)
	m, _ := strconv.ParseInt(ms, 10, 64)
	return sec*1000 + m
}
func endpoint(host, port string) netip.AddrPort {
	addr, err := netip.ParseAddr(host)
	n, e := strconv.ParseUint(port, 10, 16)
	if err != nil || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() || e != nil || n == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(addr, uint16(n))
}
func validID(s, label string) bool {
	master, sub, has := strings.Cut(s, ".")
	a, err := strconv.ParseUint(master, 10, 32)
	if err != nil {
		return false
	}
	if has {
		b, e := strconv.ParseUint(sub, 10, 32)
		if e != nil {
			return false
		}
		a |= b
	}
	return labelPattern.MatchString(label) && (a == 0) == (label == "Unknown")
}

// Read checks the whole batch before returning any result. Accept native IPv4
// or IPv6 pairs. Never unmap, infer an interface, or guess a reversed tuple.
func Read(input io.Reader, c Capture) (classification.Batch, error) {
	var zero classification.Batch
	if input == nil || c.Version != "4.2.0" || !c.GuessDisabled || c.Producer == "" || len(c.Producer) > 64 || (c.Ingress != "lan" && c.Ingress != "wg") || c.StartMS <= 0 || c.EndMS < c.StartMS || c.EndMS-c.StartMS > 60000 {
		return zero, ErrExport
	}
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || len(raw) > limit {
		return zero, ErrExport
	}
	r := csv.NewReader(bytes.NewReader(raw))
	r.ReuseRecord = true
	header, err := r.Read()
	if err != nil || len(header) > 512 {
		return zero, ErrExport
	}
	cols := make(map[string]int, len(header))
	for i, k := range header {
		if _, ok := cols[k]; ok {
			return zero, ErrExport
		}
		cols[k] = i
	}
	for _, k := range []string{"#flow_id", "protocol", "first_seen", "last_seen", "src_ip", "src_port", "dst_ip", "dst_port", "ndpi_proto_num", "ndpi_proto"} {
		if _, ok := cols[k]; !ok {
			return zero, ErrExport
		}
	}
	b := classification.Batch{Producer: c.Producer, Ingress: c.Ingress, StartMS: c.StartMS, EndMS: c.EndMS}
	ids := map[uint64]bool{}
	tuples := map[classification.Tuple]bool{}
	for {
		row, err := r.Read()
		if err == io.EOF {
			return b, nil
		}
		if err != nil || len(b.Rows) >= 1024 {
			return zero, ErrExport
		}
		get := func(k string) string { return row[cols[k]] }
		id, err := strconv.ParseUint(get("#flow_id"), 10, 32)
		if err != nil || ids[id] {
			return zero, ErrExport
		}
		ids[id] = true
		t := classification.Tuple{Source: endpoint(get("src_ip"), get("src_port")), Destination: endpoint(get("dst_ip"), get("dst_port"))}
		switch get("protocol") {
		case "6":
			t.Protocol = "tcp"
		case "17":
			t.Protocol = "udp"
		default:
			return zero, ErrExport
		}
		if !t.Source.IsValid() || !t.Destination.IsValid() || t.Source.Addr().BitLen() != t.Destination.Addr().BitLen() || tuples[t] {
			return zero, ErrExport
		}
		tuples[t] = true
		first, last := timestamp(get("first_seen")), timestamp(get("last_seen"))
		num, label := get("ndpi_proto_num"), get("ndpi_proto")
		if first < c.StartMS || last > c.EndMS || last < first || !validID(num, label) {
			return zero, ErrExport
		}
		// Clone the two small fields to avoid pinning an entire record with SNI.
		b.Rows = append(b.Rows, classification.Observation{Tuple: t, FirstMS: first, LastMS: last, ProtocolID: strings.Clone(num), Label: strings.Clone(label)})
	}
}
