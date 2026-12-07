package main

import (
	"bytes"
	"context"
	"crypto/rand"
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
	if target.policy.Transport == "source-a2s" {
		request = bytes.Clone(sourceInfoQuery)
	} else if _, err := rand.Read(request); err != nil {
		return "request"
	}
	for i := 0; i < 2; i++ {
		if _, err := socket.Write(request); err != nil {
			return applicationNetworkOutcome(err)
		}
		n, err := socket.Read(reply[:])
		if err != nil {
			return applicationNetworkOutcome(err)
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
