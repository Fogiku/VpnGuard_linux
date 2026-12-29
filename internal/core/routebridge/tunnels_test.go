package routebridge

import "testing"

func TestCheckedTunnels(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		stamp, now              int64
		enabled, ready, invalid bool
	}{
		{"fresh", 995, 1000, true, true, false}, {"last-second", 830, 1009, true, true, false}, {"stale", 829, 1001, true, false, false}, {"zero", 0, 1001, true, false, false}, {"missing", -1, 1000, true, false, false}, {"future", 1001, 1000, true, false, true}, {"expired", 990, 1010, true, false, true}, {"disabled", 995, 1000, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := TunnelProbe{LinkUp: true, RouteReady: true, Reachable: true}
			if tc.stamp >= 0 {
				p.Handshake = &tc.stamp
			}
			enabled := map[string]bool{"a": tc.enabled, "b": true}
			up, end, err := CheckedTunnels(enabled, map[string]TunnelProbe{"a": p}, 1000, tc.now)
			if (err != nil) != tc.invalid || up["a"] != tc.ready || up["b"] || !enabled["b"] || err == nil && end != 1010 {
				t.Fatal(up, end, err)
			}
		})
	}
}
