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

func TestTunnelMonitorContinuity(t *testing.T) {
	var monitor TunnelMonitor
	enabled := map[string]bool{"a": true}
	stamp := int64(990)
	probes := map[string]TunnelProbe{"a": {LinkUp: true, RouteReady: true, Reachable: true, Handshake: &stamp}}
	for _, step := range []struct {
		seq       uint64
		seen, now int64
		state     string
	}{
		{1, 1000, 1000, "ready"},
		{3, 1001, 1001, "recovering"}, // dropped sensor sample
		{4, 1001, 1002, "recovering"}, // repeating a probe is not confirmation
		{5, 1002, 1002, "recovering"},
		{6, 1003, 1003, "ready"},
		{7, 1011, 1013, "recovering"}, // previous lease expired in transit
		{8, 1021, 1021, "recovering"}, // first confirmation expired
		{9, 1023, 1023, "ready"},
	} {
		health, err := monitor.Observe(step.seq, enabled, probes, step.seen, step.now)
		if err != nil || health.States["a"] != step.state || health.Up["a"] != (step.state == "ready") || health.Until != step.seen+10 || !enabled["a"] {
			t.Fatal(step, health, err)
		}
		// No returned map aliases internal state or the host's inventory.
		delete(health.Up, "a")
		health.States["a"] = "bad"
	}
}

func TestTunnelMonitorRejectsReplaysAndSubstitution(t *testing.T) {
	stamp := int64(990)
	p := TunnelProbe{LinkUp: true, RouteReady: true, Reachable: true, Handshake: &stamp}
	for _, tc := range []struct {
		name                 string
		seq                  uint64
		seen, now, handshake int64
		exit                 string
	}{
		{"replay", 1, 1002, 1002, 990, "a"},
		{"clock", 2, 1000, 1000, 990, "a"},
		{"seen", 2, 999, 1002, 990, "a"},
		{"peer-time", 2, 1002, 1002, 989, "a"},
		{"inventory", 2, 1002, 1002, 990, "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var monitor TunnelMonitor
			if _, err := monitor.Observe(1, map[string]bool{"a": true}, map[string]TunnelProbe{"a": p}, 1000, 1001); err != nil {
				t.Fatal(err)
			}
			q := p
			q.Handshake = &tc.handshake
			health, err := monitor.Observe(tc.seq, map[string]bool{tc.exit: true}, map[string]TunnelProbe{tc.exit: q}, tc.seen, tc.now)
			if err == nil || health.Until != 0 || len(health.Up) > 0 {
				t.Fatal(health, err)
			}
		})
	}
}
