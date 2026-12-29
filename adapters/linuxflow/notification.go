package linuxflow

import (
	"encoding/binary"
	"net/netip"

	"vpnguard/contracts/classification"
)

// Notification is the original pre-NAT flow in a ctnetlink multicast event.
// Mark can be zero at NEW, before the first packet receives its final mark.
type Notification struct {
	Tuple    classification.Tuple
	ID, Mark uint32
	Destroy  bool
}

// Attributes in the host's Linux UAPI use native-endian, 4-aligned headers
// with network-order values. Reject duplicates, directional zones and
// ambiguous layouts. Nested flags are optional on older kernels.
func attributes(data []byte, max int) (map[uint16][]byte, bool) {
	out := map[uint16][]byte{}
	for len(data) > 0 {
		if len(data) < 4 {
			return nil, false
		}
		size := int(binary.NativeEndian.Uint16(data))
		aligned := (size + 3) &^ 3
		id := binary.NativeEndian.Uint16(data[2:]) &^ 0x8000
		if size < 4 || aligned > len(data) || id == 0 || int(id) > max || out[id] != nil {
			return nil, false
		}
		for _, v := range data[size:aligned] {
			if v != 0 {
				return nil, false
			}
		}
		out[id] = data[4:size]
		data = data[aligned:]
	}
	return out, true
}

func eventTuple(data []byte, family byte) (classification.Tuple, bool) {
	var t classification.Tuple
	parts, ok := attributes(data, 2) // CTA_TUPLE_IP, CTA_TUPLE_PROTO
	if !ok || len(parts) != 2 {
		return t, false
	}
	ip, ok := attributes(parts[1], 4)
	if !ok || len(ip) != 2 {
		return t, false
	}
	proto, ok := attributes(parts[2], 3)
	if !ok || len(proto[1]) != 1 || len(proto[2]) != 2 || len(proto[3]) != 2 {
		return t, false
	}
	switch proto[1][0] {
	case 6:
		t.Protocol = "tcp"
	case 17:
		t.Protocol = "udp"
	default:
		return t, false
	}
	first, width := uint16(1), 4
	if family == 10 {
		first, width = 3, 16
	}
	endpoints := [2]netip.AddrPort{}
	for i := range endpoints {
		raw := ip[first+uint16(i)]
		addr, ok := netip.AddrFromSlice(raw)
		port := binary.BigEndian.Uint16(proto[2+uint16(i)])
		if !ok || len(raw) != width || addr.Is4In6() || !addr.IsGlobalUnicast() || port == 0 {
			return classification.Tuple{}, false
		}
		endpoints[i] = netip.AddrPortFrom(addr, port)
	}
	t.Source, t.Destination = endpoints[0], endpoints[1]
	return t, true
}

// ParseNotification accepts exactly one kernel multicast message supplied
// by the trusted collector. The collector must check sender credentials,
// namespace, truncation and ENOBUFS independently of the untrusted bytes.
func ParseNotification(raw []byte, zone uint16) (Notification, error) {
	var zero Notification
	if len(raw) < 20 || len(raw) > 8192 || int(binary.NativeEndian.Uint32(raw)) != len(raw) ||
		binary.NativeEndian.Uint64(raw[8:]) != 0 || raw[16] != 2 && raw[16] != 10 || raw[17] != 0 || raw[18] != 0 || raw[19] != 0 {
		return zero, ErrSnapshot
	}
	kind, flags := binary.NativeEndian.Uint16(raw[4:]), binary.NativeEndian.Uint16(raw[6:])
	// CT_NEW also represents UPDATE, distinguished by CREATE|EXCL.
	if !(kind == 0x100 && flags == 0x600 || kind == 0x102 && flags == 0) {
		return zero, ErrSnapshot
	}
	a, ok := attributes(raw[20:], 26)
	if !ok || len(a[12]) != 4 {
		return zero, ErrSnapshot
	} // CTA_ID
	if b := a[18]; b != nil {
		if len(b) != 2 || binary.BigEndian.Uint16(b) != zone {
			return zero, ErrSnapshot
		}
	} else if zone != 0 {
		return zero, ErrSnapshot
	}
	n := Notification{ID: binary.BigEndian.Uint32(a[12]), Destroy: kind == 0x102}
	if n.ID == 0 {
		return zero, ErrSnapshot
	}
	if b := a[8]; b != nil {
		if len(b) != 4 {
			return zero, ErrSnapshot
		}
		n.Mark = binary.BigEndian.Uint32(b)
	}
	n.Tuple, ok = eventTuple(a[1], raw[16])
	if !ok {
		return zero, ErrSnapshot
	}
	if b := a[2]; b != nil {
		reply, ok := eventTuple(b, raw[16])
		if !ok || reply.Protocol != n.Tuple.Protocol {
			return zero, ErrSnapshot
		}
	}
	return n, nil
}

// InZone rejects malformed datagrams even when they arrive on a subscribed
// multicast group. Only the dedicated nonzero zone is part of the stream.
// The socket sees unrelated traffic as well, including the health probes.
func InZone(raw []byte, zone uint16) (bool, error) {
	if zone == 0 || len(raw) < 20 || len(raw) > 8192 || int(binary.NativeEndian.Uint32(raw)) != len(raw) || binary.NativeEndian.Uint64(raw[8:]) != 0 {
		return false, ErrSnapshot
	}
	a, ok := attributes(raw[20:], 26)
	if !ok {
		return false, ErrSnapshot
	}
	b := a[18]
	if b == nil {
		return false, nil
	}
	if len(b) != 2 {
		return false, ErrSnapshot
	}
	return binary.BigEndian.Uint16(b) == zone, nil
}
