package remoteaudit

import (
	"net/netip"
	"testing"
)

// Address-policy tests only. No listener or dial outside loopback.
func TestRemoteAuditAddressPolicy(t *testing.T) {
	host := netip.MustParseAddrPort("192.0.2.10:8443")
	client := netip.MustParseAddr("192.0.2.20")
	c := Client{Address: host}
	s := Server{}
	if c.allowed() || s.allowed(host) {
		t.Fatal("off-host access without opt-in")
	}
	c.AllowRemote = host
	s.Bind, s.ClientIP = host, client
	if !c.allowed() || !s.allowed(host) {
		t.Fatal("exact peer denied")
	}
	for _, bad := range []string{"192.0.2.10:8444", "192.0.2.11:8443", "0.0.0.0:8443", "[::]:8443"} {
		c.Address = netip.MustParseAddrPort(bad)
		if c.allowed() || s.allowed(c.Address) {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"0.0.0.0:1", "[::]:1", "[ff02::1]:1", "192.0.2.10:0", "[::ffff:192.0.2.10]:8443"} {
		ip := netip.MustParseAddrPort(bad)
		if (Client{Address: ip, AllowRemote: ip}).allowed() || (Server{Bind: ip, ClientIP: client}).allowed(ip) {
			t.Fatal(bad)
		}
	}
}
