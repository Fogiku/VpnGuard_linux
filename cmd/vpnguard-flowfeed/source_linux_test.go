package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	lf "vpnguard/adapters/linuxflow"
)

func TestFeedDrop(t *testing.T) {
	for _, tc := range []string{"overflow", "truncated", "ancillary", "wrong-pid", "wrong-group", "short", "clock", "wrap"} {
		t.Run(tc, func(t *testing.T) {
			now := time.Now()
			s := source{cfg: lf.FeedConfig{Zone: 7, Stream: 1}, now: func() time.Time { return now }, sequence: 1, last: now.UnixMilli() - 1}
			if tc == "clock" {
				s.last++
			}
			if tc == "wrap" {
				s.sequence = ^uint64(0)
			}
			s.receive = func(b, oob []byte) (int, int, int, syscall.Sockaddr, error) {
				sender := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: newGroup}
				binary.NativeEndian.PutUint32(b, 20)
				binary.NativeEndian.PutUint16(b[4:], 0x100)
				switch tc {
				case "overflow":
					return 0, 0, 0, nil, syscall.ENOBUFS
				case "truncated":
					return 20, 0, syscall.MSG_TRUNC, sender, nil
				case "ancillary":
					return 20, 0, syscall.MSG_CTRUNC, sender, nil
				case "wrong-pid":
					sender.Pid = 17
				case "wrong-group":
					sender.Groups = destroyGroup
				case "short":
					return 10, 0, 0, sender, nil
				default:
					return 0, 0, 0, nil, syscall.EAGAIN
				}
				return 20, 0, 0, sender, nil
			}
			s.query = func(context.Context, string, ...string) (string, error) {
				if tc != "wrap" {
					t.Fatal("unexpected snapshot")
				}
				return "", nil
			}
			seq := s.sequence
			if _, err := s.collect(t.Context()); err == nil || s.sequence != seq || s.through != 0 {
				t.Fatal("advanced after loss", err)
			}
		})
	}
}

func TestProbeBound(t *testing.T) {
	const key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	target := lf.Endpoint{Peer: lf.Peer{Device: "wg1", PublicKey: key}, Echo: netip.MustParseAddrPort("10.55.0.2:19001")}
	for _, tc := range []string{"ok", "link-down", "wrong-exit", "echo-failed", "changed-index", "changed-route", "other-peer"} {
		t.Run(tc, func(t *testing.T) {
			sent := false
			q := func(ctx context.Context, tool string, args ...string) (string, error) {
				switch tool + " " + strings.Join(args, " ") {
				case "/usr/sbin/ip -j link show dev wg1":
					if tc == "link-down" {
						return "[]", nil
					}
					index := 7
					if tc == "changed-index" && sent {
						index++
					}
					return fmt.Sprintf(`[{"ifindex":%d,"ifname":"wg1","flags":["UP"]}]`, index), nil
				case "/usr/sbin/ip -j route get 10.55.0.2 oif wg1":
					if tc == "wrong-exit" || tc == "changed-route" && sent {
						return `[{"dev":"wg2"}]`, nil
					}
					return `[{"dev":"wg1"}]`, nil
				case "/usr/bin/wg show wg1 latest-handshakes":
					if tc == "other-peer" {
						return "other\t1\n", nil
					}
					return fmt.Sprintf("%s\t%d\n", key, time.Now().Unix()), nil
				default:
					t.Fatal(tool, args)
					return "", nil
				}
			}
			probe := func(ctx context.Context, device string, addr netip.AddrPort) bool {
				if _, ok := ctx.Deadline(); !ok || device != "wg1" || addr != target.Echo || sent {
					t.Fatal("bad probe")
				}
				sent = true
				return tc != "echo-failed"
			}
			got, _, err := health(t.Context(), lf.FeedConfig{Tunnels: map[string]lf.Endpoint{"primary": target}}, q, probe)
			if (err != nil) != strings.HasPrefix(tc, "changed-") || got["primary"].Reachable != (tc == "ok") || sent != (tc == "ok" || tc == "echo-failed" || strings.HasPrefix(tc, "changed-")) {
				t.Fatal(got, err, sent)
			}
		})
	}
}
