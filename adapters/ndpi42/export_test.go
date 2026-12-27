package ndpi42

import (
	"os"
	"strings"
	"testing"
)

const header = "#flow_id,protocol,first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,ndpi_proto_num,ndpi_proto\n"
const row = "0,6,1700000000.000,1700000000.010,192.0.2.10,41001,198.51.100.20,80,7,HTTP\n"

var capture = Capture{"runner", "lan", "4.2.0", true, 1700000000000, 1700000003000}

func TestReader(t *testing.T) {
	if b, err := Read(strings.NewReader(header+row), capture); err != nil || len(b.Rows) != 1 || b.Rows[0].Label != "HTTP" {
		t.Fatal(b, err)
	}
	for _, bad := range []string{"", header + row + row, header + row + strings.Replace(row, "0,6", "1,6", 1), header + row + strings.Replace(row, "41001", "41002", 1), header + strings.Replace(row, "192.", "::ffff:192.", 1), header + strings.Replace(row, ",7,", ",0,", 1), header + strings.Replace(row, ".010", ".1", 1), header + strings.Replace(row, "41001", "65536", 1), strings.Replace(header, "protocol", "src_ip", 1) + row, strings.Repeat("x", 1<<20+1)} {
		if b, err := Read(strings.NewReader(bad), capture); err == nil || len(b.Rows) != 0 {
			t.Fatal("invalid batch yielded rows")
		}
	}
	c := capture
	c.GuessDisabled = false
	if _, err := Read(strings.NewReader(header+row), c); err == nil {
		t.Fatal("guesses")
	}
}
func TestReaderActualCSV(t *testing.T) {
	path := os.Getenv("VPNGUARD_NDPI_OFFLINE_CSV")
	if path == "" {
		t.Skip("requires synthetic ndpiReader 4.2 export")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := Read(f, capture)
	if err != nil || len(b.Rows) != 4 {
		t.Fatal(err, len(b.Rows))
	}
	wanted := map[uint16]string{41001: "HTTP", 41002: "DNS", 41003: "Unknown", 41004: "HTTP.YouTube"}
	for _, r := range b.Rows {
		port := r.Tuple.Source.Port()
		if wanted[port] != r.Label {
			t.Fatal(port, r.Label)
		}
		delete(wanted, port)
	}
	if len(wanted) != 0 {
		t.Fatal(wanted)
	}
}
