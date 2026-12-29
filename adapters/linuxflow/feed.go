package linuxflow

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/netip"
)

// One private lab namespace, dedicated zone and exact set of source addresses.
// Stream is a new nonzero nonce chosen by the trusted launcher on every start.
type FeedConfig struct {
	NetNS, Stream             uint64
	Scope, Ingress, Interface string
	Zone                      uint16
	Clients                   []netip.Addr
	Tunnels                   map[string]Endpoint
}

type Endpoint struct {
	Peer Peer
	Echo netip.AddrPort
}

type Event struct {
	Number          uint64
	AtMS            int64
	Message         []byte
	ObservationOnly bool `json:",omitempty"`
}

type Journal struct {
	Stream, Through uint64
	UntilMS         int64
	Overflow        bool
	Events          []Event
}

type Probe struct{ LinkUp, RouteReady, Reachable bool }
type Feed struct {
	Config                      FeedConfig
	Sequence                    uint64
	Conntrack, LatestHandshakes string
	Journal                     Journal
	Probes                      map[string]Probe
}

func deviceName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 15 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '+') {
			return false
		}
	}
	return true
}

func (c FeedConfig) Valid() bool {
	if c.NetNS == 0 || c.Stream == 0 || c.Zone == 0 || len(c.Scope) < 1 || len(c.Scope) > 64 || (c.Ingress != "lan" && c.Ingress != "wg") || !deviceName(c.Interface) || c.Interface == "lo" || len(c.Clients) == 0 || len(c.Clients) > 4096 || len(c.Tunnels) > 4 {
		return false
	}
	clients := map[netip.Addr]bool{}
	for _, ip := range c.Clients {
		if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" || clients[ip] {
			return false
		}
		clients[ip] = true
	}
	devices := map[string]bool{c.Interface: true, "lo": true}
	for name, t := range c.Tunnels {
		ip := t.Echo.Addr()
		if len(name) == 0 || len(name) > 64 || !t.Peer.Valid() || devices[t.Peer.Device] || !ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" || t.Echo.Port() == 0 || clients[ip] {
			return false
		}
		devices[t.Peer.Device] = true
	}
	return true
}

const feedLimit = 4 << 20

func WriteFeed(w io.Writer, f Feed) error {
	data, err := json.Marshal(f)
	if err != nil || len(data) > feedLimit {
		return ErrSnapshot
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	frame = append(frame, data...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

// Unexpected EOF on the sensor pipe must never become a clean end of watch.
func ReadFeed(r io.Reader) (Feed, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Feed{}, ErrSnapshot
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > feedLimit {
		return Feed{}, ErrSnapshot
	}
	data := make([]byte, n)
	var f Feed
	if _, err := io.ReadFull(r, data); err != nil || json.Unmarshal(data, &f) != nil || !f.Config.Valid() {
		return Feed{}, ErrSnapshot
	}
	encoded, err := json.Marshal(f)
	if err != nil || !bytes.Equal(encoded, data) {
		return Feed{}, ErrSnapshot
	}
	return f, nil
}
