package remote

import "net/netip"

// Even with identical credentials, observer links cannot negotiate control.
const ObserverALPN = "vpnguard-observe/1"
const ObserverReady = "OBSERVE/1\n"

// ObserverPair allows a routed private pair or two loopback addresses for
// tests. No wildcard, public address, scoped alias or implicit dual stack.
func ObserverPair(controller netip.AddrPort, gateway netip.Addr) bool {
	c := controller.Addr()
	return controller.Port() != 0 && c.IsValid() && gateway.IsValid() &&
		c != gateway && c.BitLen() == gateway.BitLen() && !c.Is4In6() && !gateway.Is4In6() &&
		c.Zone() == "" && gateway.Zone() == "" &&
		(c.IsPrivate() && gateway.IsPrivate() || c.IsLoopback() && gateway.IsLoopback())
}

// Observable is an explicit allowlist. Future operations are opt-in.
func (q Request) Observable() bool {
	return q.Change == nil && q.After == 0 && (q.Method == "snapshot" || q.Method == "capabilities" || q.Method == "close")
}
