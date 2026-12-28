package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	lf "vpnguard/adapters/linuxflow"
)

type echo func(context.Context, string, netip.AddrPort) bool

// Use a literal private endpoint controlled by the lab. TCP success alone
// cannot prove that the configured echo service answered on this device.
func checkEcho(ctx context.Context, device string, target netip.AddrPort) bool {
	d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var inner error
		err := raw.Control(func(fd uintptr) {
			inner = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
		})
		if err != nil {
			return err
		}
		return inner
	}}
	c, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return false
	}
	defer c.Close()
	until, ok := ctx.Deadline()
	if !ok || c.SetDeadline(until) != nil {
		return false
	}
	var request, reply [24]byte
	if _, err = rand.Read(request[:]); err != nil {
		return false
	}
	if n, err := c.Write(request[:]); err != nil || n != len(request) {
		return false
	}
	_, err = io.ReadFull(c, reply[:])
	return err == nil && reply == request && ctx.Err() == nil
}

func link(ctx context.Context, device string, query query) int {
	data, err := query(ctx, "/usr/sbin/ip", "-j", "link", "show", "dev", device)
	var links []struct {
		Ifindex int
		Ifname  string
		Flags   []string
	}
	if err != nil || json.Unmarshal([]byte(data), &links) != nil || len(links) != 1 || links[0].Ifname != device || !slices.Contains(links[0].Flags, "UP") {
		return 0
	}
	return links[0].Ifindex
}

func path(ctx context.Context, t lf.Endpoint, query query) bool {
	data, err := query(ctx, "/usr/sbin/ip", "-j", "route", "get", t.Echo.Addr().String(), "oif", t.Peer.Device)
	var routes []struct{ Dev, Type string }
	return err == nil && json.Unmarshal([]byte(data), &routes) == nil && len(routes) == 1 && routes[0].Dev == t.Peer.Device && (routes[0].Type == "" || routes[0].Type == "unicast")
}

// Dedicated one-peer WireGuard interfaces only. Never read a full dump,
// private keys, or the inventory of other interfaces.
func handshake(ctx context.Context, peer lf.Peer, query query) (string, bool) {
	data, err := query(ctx, "/usr/bin/wg", "show", peer.Device, "latest-handshakes")
	if err != nil || strings.Count(data, "\n") != 1 {
		return "", false
	}
	line := peer.Device + "\t" + data
	result, err := lf.Handshakes(line, time.Now().Unix())
	_, ok := result[peer]
	return line, err == nil && ok
}

func health(ctx context.Context, c lf.FeedConfig, query query, echo echo) (map[string]lf.Probe, string, error) {
	probes := map[string]lf.Probe{}
	var stamps strings.Builder
	for _, exit := range slices.Sorted(maps.Keys(c.Tunnels)) {
		t := c.Tunnels[exit]
		device := t.Peer.Device
		before := link(ctx, device, query)
		p := lf.Probe{LinkUp: before > 0}
		if p.LinkUp {
			p.RouteReady = path(ctx, t, query)
			if p.RouteReady {
				if _, ok := handshake(ctx, t.Peer, query); ok {
					work, stop := context.WithTimeout(ctx, 500*time.Millisecond)
					p.Reachable = echo(work, device, t.Echo) && work.Err() == nil
					stop()
					if before != link(ctx, device, query) || !path(ctx, t, query) {
						return nil, "", lf.ErrSnapshot
					}
					stamp, ok := handshake(ctx, t.Peer, query)
					if !ok {
						return nil, "", lf.ErrSnapshot
					}
					stamps.WriteString(stamp)
				}
			}
		}
		probes[exit] = p
	}
	if ctx.Err() != nil {
		return nil, "", fmt.Errorf("health deadline: %w", ctx.Err())
	}
	return probes, stamps.String(), nil
}
