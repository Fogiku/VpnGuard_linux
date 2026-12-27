// Package classification carries normalized original-direction observations.
// A label alone is never authorization to forward a packet.
package classification

import "net/netip"

type Tuple struct {
	Source, Destination netip.AddrPort
	Protocol            string
}
type Observation struct {
	Tuple             Tuple
	FirstMS, LastMS   int64
	ProtocolID, Label string
}
type Batch struct {
	Producer, Ingress string
	StartMS, EndMS    int64
	Rows              []Observation
}
