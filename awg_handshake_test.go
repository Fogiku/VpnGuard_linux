package main

import (
	"testing"
	awgconf "vpnguard/internal/provider/amnezia"
)

func TestAWGHandshakeAcrossPeers(t *testing.T) {
	const now = 1000
	for _, output := range []string{"old 50\ninvalid x\nactive 999\nfuture 1001", "active 999\nold 50", "never 0\nactive 999"} {
		if got := awgconf.LatestHandshake(output, now); got != 999 {
			t.Fatalf("got timestamp %d", got)
		}
	}
	for _, stamp := range []int64{0, 1001, 820, 821, 1000} {
		recent, text := awgconf.HandshakeStatus(stamp, now)
		if recent != (stamp >= 821 && stamp <= 1000) || text == "" {
			t.Fatalf("stamp %d: %v %q", stamp, recent, text)
		}
	}
}
