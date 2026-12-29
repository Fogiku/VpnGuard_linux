package support

import (
	"net/netip"
	"testing"
)

func TestTailscaleTransportIsolation(t *testing.T) {
	ts := tailLink{7, netip.MustParseAddr("100.78.1.25")}
	for _, ssh := range []bool{false, true} {
		for _, v := range []string{"tailscale:0", "tailscale:65536", "tailscale:80:22", "tailscale:443/udp", "0.0.0.0:38473", "127.0.0.1:38473", "100.78.1.25:38474"} {
			if _, err := ts.resolve(v, ssh); err == nil {
				t.Errorf("accepted %q", v)
			}
		}
		if _, err := (tailLink{}).resolve("tailscale:38473", ssh); err == nil {
			t.Fatal("tailnet binding bypassed")
		}
		if addr, err := ts.resolve("tailscale:38474", ssh); err != nil || addr != "100.78.1.25:38474" {
			t.Fatalf("resolution %s %v", addr, err)
		}
	}
	if _, err := (tailLink{}).resolve("100.78.1.25:38474", true); err == nil {
		t.Fatal("shared ISP range accepted for ordinary SSH")
	}
}
