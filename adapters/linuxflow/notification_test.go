package linuxflow

import (
	"encoding/binary"
	"testing"
)

// Native Linux nlmsghdr and nlattr, big-endian addresses, ports and IDs.
func attr(id uint16, b ...byte) []byte {
	data := make([]byte, (len(b)+7)&^3)
	binary.NativeEndian.PutUint16(data, uint16(4+len(b)))
	binary.NativeEndian.PutUint16(data[2:], id)
	copy(data[4:], b)
	return data
}

func sampleMessage(family byte, drop bool) []byte {
	raw := make([]byte, 20)
	raw[16] = family
	if drop {
		binary.NativeEndian.PutUint16(raw[4:], 0x102)
	} else {
		binary.NativeEndian.PutUint16(raw[4:], 0x100)
		binary.NativeEndian.PutUint16(raw[6:], 0x600)
	}
	ips := append(attr(1, 10, 1, 1, 10), attr(2, 192, 0, 2, 20)...)
	if family == 10 {
		a := [16]byte{0x20, 1, 0xd, 0xb8, 15: 1}
		ips = attr(3, a[:]...)
		a[15] = 2
		ips = append(ips, attr(4, a[:]...)...)
	}
	proto := append(attr(1, 17), attr(2, 0x10, 0x20)...)
	proto = append(proto, attr(3, 0, 53)...)
	t := append(attr(0x8001, ips...), attr(0x8002, proto...)...)
	raw = append(raw, attr(0x8001, t...)...)
	raw = append(raw, attr(12, 0, 0, 0, 19)...)
	raw = append(raw, attr(8, 0, 0, 0, 77)...)
	raw = append(raw, attr(18, 0, 7)...)
	binary.NativeEndian.PutUint32(raw, uint32(len(raw)))
	return raw
}

func TestNotification(t *testing.T) {
	for _, family := range []byte{2, 10} {
		for _, drop := range []bool{false, true} {
			raw := sampleMessage(family, drop)
			n, err := ParseNotification(raw, 7)
			if err != nil || n.Destroy != drop || n.ID != 19 || n.Mark != 77 || n.Tuple.Protocol != "udp" || n.Tuple.Source.Port() != 4128 || n.Tuple.Destination.Port() != 53 || n.Tuple.Destination.Addr().Is4() != (family == 2) {
				t.Fatal(n, err)
			}
			for k := range raw {
				if _, e := ParseNotification(raw[:k], 7); e == nil {
					t.Fatalf("truncation at %d", k)
				}
			}
			if _, e := ParseNotification(raw, 8); e == nil {
				t.Fatal("foreign zone")
			}
		}
	}
	raw := sampleMessage(2, false)
	for _, offset := range []int{4, 6, 8, 12, 16, 17, 18, 20, 22, 24, 28, 30, 44, 52, 53, 58, 62, 70, 74, 82} {
		b := append([]byte(nil), raw...)
		b[offset] ^= 0x40
		if _, e := ParseNotification(b, 7); e == nil {
			t.Errorf("accepted invalid field %d", offset)
		}
	}
	for _, part := range [][]byte{attr(12, 0, 0, 0, 19), attr(18, 0, 7), attr(8, 0, 0, 0, 77), attr(2, 0, 0, 0, 0)} {
		b := append(append([]byte(nil), raw...), part...)
		binary.NativeEndian.PutUint32(b, uint32(len(b)))
		if _, e := ParseNotification(b, 7); e == nil {
			t.Fatal("duplicate or malformed tuple")
		}
	}
}
