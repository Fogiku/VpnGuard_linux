package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"
)

var sourceInfoQuery = append([]byte{0xff, 0xff, 0xff, 0xff, 0x54}, []byte("Source Engine Query\x00")...)

func probeGameUDP(ctx context.Context, target applicationTarget, binding dnsEgressBinding) string {
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return "binding"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	socket, err := dialer.DialContext(ctx, "udp4", target.addr.String())
	if err != nil {
		return applicationNetworkOutcome(err)
	}
	defer socket.Close()
	deadline, _ := ctx.Deadline()
	_ = socket.SetDeadline(deadline)
	var reply [1400]byte
	request := make([]byte, 16)
	switch target.policy.Transport {
	case "source-a2s":
		request = bytes.Clone(sourceInfoQuery)
	case "ntp":
		request = make([]byte, 48)
		request[0] = 0x23
		if _, err := rand.Read(request[40:48]); err != nil {
			return "request"
		}
	case "stun":
		request = make([]byte, 20)
		binary.BigEndian.PutUint16(request[:2], 1)
		binary.BigEndian.PutUint32(request[4:8], 0x2112a442)
		if _, err := rand.Read(request[8:]); err != nil {
			return "request"
		}
	default:
		if _, err := rand.Read(request); err != nil {
			return "request"
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := socket.Write(request); err != nil {
			return applicationNetworkOutcome(err)
		}
		n, err := socket.Read(reply[:])
		if err != nil {
			return applicationNetworkOutcome(err)
		}
		if target.policy.Transport == "ntp" {
			if validNTPReply(reply[:n], request) {
				return "responding"
			}
			return "unknown"
		}
		if target.policy.Transport == "stun" {
			if validSTUNBindingReply(reply[:n], request) {
				return "responding"
			}
			return "unknown"
		}
		if target.policy.Transport != "source-a2s" {
			if bytes.Equal(reply[:n], request) {
				return "responding"
			}
			return "unknown"
		}
		if n < 6 || !bytes.Equal(reply[:4], sourceInfoQuery[:4]) {
			return "unknown"
		}
		if reply[4] == 0x49 && n < len(reply) && bytes.Count(reply[6:n], []byte{0}) >= 4 {
			return "responding"
		}
		if reply[4] != 0x41 || n != 9 || i != 0 {
			return "unknown"
		}
		request = append(request, reply[5:9]...)
	}
	return "unknown"
}

func validSTUNBindingReply(reply, request []byte) bool {
	if len(request) != 20 || len(reply) < 20 || binary.BigEndian.Uint16(reply[:2]) != 0x0101 ||
		int(binary.BigEndian.Uint16(reply[2:4])) != len(reply)-20 || !bytes.Equal(reply[4:20], request[4:20]) {
		return false
	}
	for offset := 20; offset+4 <= len(reply); {
		attribute := binary.BigEndian.Uint16(reply[offset : offset+2])
		size := int(binary.BigEndian.Uint16(reply[offset+2 : offset+4]))
		if offset+4+size > len(reply) {
			return false
		}
		if (attribute == 0x20 || attribute == 1) && (size == 8 && reply[offset+5] == 1 || size == 20 && reply[offset+5] == 2) {
			return true
		}
		offset += 4 + ((size + 3) &^ 3)
	}
	return false
}

func validNTPReply(reply, request []byte) bool {
	if len(reply) < 48 || len(request) != 48 {
		return false
	}
	version := reply[0] >> 3 & 7
	return reply[0]>>6 != 3 && reply[0]&7 == 4 && (version == 3 || version == 4) &&
		reply[1] > 0 && reply[1] < 16 && bytes.Equal(reply[24:32], request[40:48]) &&
		binary.BigEndian.Uint64(reply[40:48]) != 0
}
