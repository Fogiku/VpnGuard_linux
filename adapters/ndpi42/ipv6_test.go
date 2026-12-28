package ndpi42

import (
	"os"
	"strings"
	"testing"
)

func TestNativeIPv6(t *testing.T) {
	v6 := strings.NewReplacer("192.0.2.10", "2001:db8:1::10", "198.51.100.20", "2001:db8:2::20").Replace(row)
	for _, transport := range []string{"6", "17"} {
		b, err := Read(strings.NewReader(header+strings.Replace(v6, ",6,", ","+transport+",", 1)), capture)
		if err != nil || len(b.Rows) != 1 || !b.Rows[0].Tuple.Source.Addr().Is6() || b.Rows[0].Tuple.Destination.Addr().String() != "2001:db8:2::20" {
			t.Fatal(b, err)
		}
	}
	for _, bad := range []string{"192.0.2.10", "::ffff:192.0.2.10", "::1", "ff02::1", "::", "fe80::a", "2001:db8:1::10%eth0"} {
		b, err := Read(strings.NewReader(header+strings.Replace(v6, "2001:db8:1::10", bad, 1)), capture)
		if err == nil || len(b.Rows) != 0 {
			t.Fatal("bad address", bad)
		}
	}
}

func TestReaderActualIPv6CSV(t *testing.T) {
	path := os.Getenv("VPNGUARD_NDPI_OFFLINE_V6_CSV")
	if path == "" {
		t.Skip("requires synthetic IPv6 TCP export")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := Read(f, capture)
	if err != nil || len(b.Rows) != 1 || b.Rows[0].Tuple.Source.String() != "[2001:db8:1::10]:41004" || b.Rows[0].Tuple.Destination.String() != "[2001:db8:2::20]:80" || b.Rows[0].ProtocolID != "7.124" || b.Rows[0].Label != "HTTP.YouTube" {
		t.Fatal(b, err)
	}
}
