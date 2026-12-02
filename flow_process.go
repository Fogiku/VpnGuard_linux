package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

// A peer may represent a NAT router. Socket matches are endpoint evidence,
// not proof that the router preserved a particular client's source port.
type socketSnapshot struct {
	At   int64
	Peer string
	TCP  map[string]string
}

func recentSocketSnapshot(now, sampled time.Time) socketSnapshot {
	f, err := os.Open("/run/vpnguard-windows-sockets.json")
	if err != nil {
		return socketSnapshot{}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 262145))
	var s socketSnapshot
	if err != nil || len(data) > 262144 || json.Unmarshal(data, &s) != nil || len(s.TCP) > 2048 {
		return socketSnapshot{}
	}
	age := now.Sub(time.Unix(s.At, 0))
	skew := sampled.Sub(time.Unix(s.At, 0))
	if age < -5*time.Second || age > 35*time.Second || skew < -30*time.Second || skew > 30*time.Second {
		return socketSnapshot{}
	}
	return s
}

func (s socketSnapshot) process(r flowRow) string {
	if r.Protocol != "tcp" || r.Source != s.Peer {
		return ""
	}
	return s.TCP[strconv.Itoa(r.SourcePort)+"/"+net.JoinHostPort(r.Destination, strconv.Itoa(r.DestinationPort))]
}
