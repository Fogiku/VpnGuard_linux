package remote

import (
	"net/netip"
	"testing"
)

func TestObserverPair(t *testing.T) {
	for _, tc := range []struct {
		controller, gateway string
		want                bool
	}{
		{"10.2.0.1:7443", "192.168.11.2", true},
		{"[fd23::1]:7443", "fd23::2", true},
		{"127.0.0.1:7443", "127.0.0.2", true},
		{"127.0.0.1:7443", "10.0.0.2", false},
		{"[fd23::1]:7443", "10.0.0.2", false},
		{"0.0.0.0:7443", "10.0.0.2", false},
		{"10.2.0.1:7443", "0.0.0.0", false},
		{"10.2.0.1:7443", "10.2.0.1", false},
		{"10.2.0.1:7443", "203.0.113.1", false},
		{"203.0.113.1:7443", "10.2.0.1", false},
		{"[::ffff:10.2.0.1]:7443", "::ffff:10.2.0.2", false},
		{"[fd23::1]:7443", "fd23::2%zone", false},
		{"10.2.0.1:0", "10.2.0.2", false},
	} {
		if ObserverPair(netip.MustParseAddrPort(tc.controller), netip.MustParseAddr(tc.gateway)) != tc.want {
			t.Error(tc)
		}
	}
}
func TestObserverAllowlist(t *testing.T) {
	for _, method := range []string{"history", "set_pool", "future", "close", "snapshot", "capabilities"} {
		q := Request{Method: method}
		if q.Observable() != (method == "snapshot" || method == "capabilities" || method == "close") {
			t.Error(method)
		}
		q.Change = &Edit{}
		if q.Observable() {
			t.Error("edit", method)
		}
	}
}
