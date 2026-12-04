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
		m := wgServer{rates: map[string]*[2]wgByteCounter{}, d: wgData{Clients: []*WgClient{client}}}
		count, _ := m.updateClients(map[string][]string{"peer": {"", "", "", "", strconv.FormatInt(tc.stamp, 10), "0", "0"}}, now)
		if client.On != tc.on || (count == 1) != tc.on || client.Seen != tc.seen {
			t.Fatalf("stamp=%d disabled=%v: got online=%v count=%d seen=%q", tc.stamp, tc.off, client.On, count, client.Seen)
		}
	}
}

func TestWGDumpRecovery(t *testing.T) {
	peer := &WgClient{IP: "10.1.0.2", Pub: "peer"}
	disabled := &WgClient{IP: "10.1.0.3", Off: true}
	m := wgServer{rates: map[string]*[2]wgByteCounter{}, d: wgData{Clients: []*WgClient{peer, disabled}}}
	dump := map[string][]string{"peer": {"", "", "", "", "1000", "200", "400"}}
	m.updateClients(dump, 1000)
	m.metric("clients", 1)
	m.metric("rx", 350)
	peer.Rx, peer.Tx = 100, 350
	m.invalidatePeerReadings()
	if peer.On || peer.Rx != 0 || peer.Tx != 0 || peer.Seen != "нет данных WireGuard" || disabled.Seen != "отключён" || len(m.rates) != 0 || len(m.Metrics()) != 0 {
		t.Fatal("stale readings after failed dump")
	}
	dump["peer"][5] = "10000"
	dump["peer"][6] = "30000"
	n, _ := m.updateClients(dump, 1001)
	if n != 1 || !peer.On || peer.Rx != 0 || peer.Tx != 0 {
		t.Fatal("recovery compared counters across the gap")
	}
	m.updateClients(map[string][]string{}, 1002)
	if len(m.rates) != 0 {
		t.Fatal("missing peer retained baseline")
	}
}

func TestWGPeerRateIdentity(t *testing.T) {
	peer := &WgClient{IP: "10.1.0.2", Pub: "old"}
	m := wgServer{rates: map[string]*[2]wgByteCounter{}, d: wgData{Clients: []*WgClient{peer}}}
	sample := func(key, bytes string) {
		m.updateClients(map[string][]string{key: {"", "", "", "", "1000", bytes, bytes}}, 1000)
	}
	sample("old", "1")
	peer.Pub = "new"
	sample("new", "1000")
	if peer.Rx != 0 || peer.Tx != 0 {
		t.Fatal("new peer inherited the old peer's counters")
	}
	sample("new", "2000")
	if peer.Rx <= 0 || peer.Tx <= 0 {
		t.Fatal("same peer lost its baseline")
	}
	m.d.Clients = nil
	sample("new", "3000")
	if len(m.rates) != 0 {
		t.Fatal("removed peer retained a baseline")
	}
}

func TestWGCounterPrecisionAndRecovery(t *testing.T) {
	peer := &WgClient{IP: "10.1.0.2", Pub: "p"}
	m := wgServer{d: wgData{Clients: []*WgClient{peer}}}
	sample := func(rx, tx string) { m.updateClients(map[string][]string{"p": {"", "", "", "", "1000", rx, tx}}, 1000) }
	sample("9007199254740992", "10")
	sample("9007199254740993", "20")
	if !(peer.Rx > 0) {
		t.Fatal("lost one byte above float64 integer precision")
	}
	sample("NaN", "30")
	if peer.Rx != 0 || !(peer.Tx > 0) || !peer.On {
		t.Fatal("bad RX disturbed the valid readings")
	}
	sample("500", "40")
	if peer.Rx != 0 {
		t.Fatal("rate calculated across invalid reading")
	}
	sample("501", "50")
	if !(peer.Rx > 0) {
		t.Fatal("rate did not recover")
	}
}
