package linuxflow

import (
	"strings"
	"testing"
)

const tcp = "ipv4 2 tcp 6 431990 ESTABLISHED src=192.0.2.1 dst=198.51.100.10 sport=32000 dport=443 packets=8 bytes=900 src=198.51.100.10 dst=203.0.113.1 sport=443 dport=61000 packets=9 bytes=1400 [ASSURED] mark=101 zone=7 use=1 id=345\n"
const udp = "ipv6 10 udp 17 96 src=2001:db8::1 dst=2001:db8::2 sport=3333 dport=53 src=2001:db8::2 dst=2001:db8::1 sport=53 dport=3333 [ASSURED] mark=102 zone=7 id=346\n"

func TestConntrack(t *testing.T) {
	rows, err := Conntrack(tcp+udp, 7)
	if err != nil || len(rows) != 2 || rows[0].Tuple.Source.String() != "192.0.2.1:32000" || rows[0].Mark != 101 || rows[0].ID != 345 || rows[1].Tuple.Destination.String() != "[2001:db8::2]:53" || rows[1].Timeout != 96 {
		t.Fatal(rows, err)
	}
	if rows, err := Conntrack(strings.Replace(tcp, " zone=7", "", 1), 0); err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if rows, err := Conntrack("", 7); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	for _, bad := range []string{
		tcp, strings.Replace(tcp, "id=345", "id=346", 1), strings.Replace(udp, "id=346", "id=345", 1), udp[:len(udp)-1],
		strings.Replace(udp, "10 udp", "2 udp", 1), strings.Replace(udp, "udp 17", "udp 6", 1),
		strings.Replace(udp, "2001:db8::1", "::ffff:192.0.2.1", 1), strings.Replace(udp, "2001:db8::1", "fe80::1%wg0", 1),
		strings.Replace(udp, "2001:db8::1", "192.0.2.1", 1), strings.Replace(udp, "zone=7", "zone=0", 1),
		strings.Replace(udp, "zone=7", "", 1), strings.Replace(udp, "mark=102", "mark=0", 1), strings.Replace(udp, "96 src", "0 src", 1),
		strings.Replace(udp, "ASSURED", "UNREPLIED", 1), strings.Replace(tcp, "ESTABLISHED", "CLOSE_WAIT", 1),
		strings.Replace(udp, "3333", "65536", 1), strings.Replace(udp, "mark=102", "mark=102 mark=101", 1),
		strings.Replace(udp, "mark=102", "mark=9999999999", 1), strings.Replace(udp, "id=346", "id=0", 1), strings.Replace(udp, "id=346", "id=346 [OFFLOAD]", 1),
		strings.Repeat("x", 2049) + "\n", strings.Repeat("x", 2<<20) + "\n",
	} {
		if rows, err := Conntrack(tcp+bad, 7); err == nil || len(rows) > 0 {
			t.Fatal("accepted invalid batch")
		}
	}
}

const pub = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

func TestHandshakes(t *testing.T) {
	raw := "wg0\t" + pub + "\t1700000000\n"
	rows, err := Handshakes(raw+"wg1\t"+pub+"\t0\n", 1700000001)
	if err != nil || len(rows) != 2 || rows[Peer{"wg0", pub}] != 1700000000 {
		t.Fatal(err)
	}
	for _, bad := range []string{raw + raw, "wg0\t" + pub + "\t1800000000\n", "wg0\t" + pub + "\t123\textra\n", "wg0\tinvalid\t0\n", "../wg0\t" + pub + "\t0\n", raw[:len(raw)-1]} {
		if rows, err := Handshakes(bad, 1700000001); err == nil || len(rows) > 0 {
			t.Fatal("accepted malformed wg export")
		}
	}
}
