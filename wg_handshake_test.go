package main

import (
	"strconv"
	"testing"
)

func TestWGHandshakeStatus(t *testing.T) {
	const now int64 = 1000
	for _, tc := range []struct {
		stamp   int64
		off, on bool
		seen    string
	}{
		{now + 1, false, false, "время рукопожатия в будущем"},
		{now, false, true, "0 с назад"}, {now - 179, false, true, "2 мин назад"},
		{now - 180, false, false, "3 мин назад"}, {0, false, false, "не подключался"},
		{now, true, false, "отключён"},
	} {
		client := &WgClient{Pub: "peer", IP: "10.1.0.2", Off: tc.off}
		m := wgServer{rates: map[string]*[2]rate{}, d: wgData{Clients: []*WgClient{client}}}
		count, _ := m.updateClients(map[string][]string{"peer": {"", "", "", "", strconv.FormatInt(tc.stamp, 10), "0", "0"}}, now)
		if client.On != tc.on || (count == 1) != tc.on || client.Seen != tc.seen {
			t.Fatalf("stamp=%d disabled=%v: got online=%v count=%d seen=%q", tc.stamp, tc.off, client.On, count, client.Seen)
		}
	}
}
