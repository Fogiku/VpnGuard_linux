package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	lf "vpnguard/adapters/linuxflow"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
	"vpnguard/internal/executor/linux"
	"vpnguard/internal/netapi"
)

// Freeze the measured inventory into a single bounded dual-stack projection.
// Never infer that failure of both exits authorizes a direct connection.
func dualPlan(t *testing.T, root string, monitor *routebridge.TunnelMonitor, f lf.Feed, now int64) (launchPolicy, routing.Decision) {
	t.Helper()
	c := f.Config
	seen := f.Journal.UntilMS / 1000
	stamps, err := lf.Handshakes(f.LatestHandshakes, seen)
	if err != nil {
		t.Fatal(err)
	}
	probes := map[string]routebridge.TunnelProbe{}
	for name, tunnel := range c.Tunnels {
		p := f.Probes[name]
		ts := stamps[tunnel.Peer]
		probes[name] = routebridge.TunnelProbe{LinkUp: p.LinkUp, RouteReady: p.RouteReady, Reachable: p.Reachable, Handshake: &ts}
	}
	health, err := monitor.Observe(f.Sequence, map[string]bool{"a": true, "b": true}, probes, seen, now)
	if err != nil {
		t.Fatal(err)
	}
	member := routing.Member{Client: "one", Ingress: "lan"}
	epoch := f.Sequence
	fence := routing.Fence{Scope: c.Scope, Base: 1, Epoch: epoch, Generation: epoch}
	policy, err := routing.Compile(routing.Candidate{Fence: fence, Members: []routing.Member{member}, Default: routing.Target{Action: routing.Route, Exit: "a", Reserve: "b"}})
	if err != nil {
		t.Fatal(err)
	}
	var entries []linux.Entry
	var chosen routing.Decision
	for i, addr := range []string{"198.51.100.10", "2001:db8:100::10"} {
		for _, proto := range []string{"tcp", "udp"} {
			flow := routing.Flow{Member: member, Direction: "out", Protocol: proto, Src: c.Clients[i], Dst: netip.MustParseAddr(addr), DstPort: 18080}
			decision, e := policy.PreviewAt(fence, flow, health.Up, now)
			if e != nil || len(entries) > 0 && decision != chosen {
				t.Fatal("inconsistent decision", decision, e)
			}
			chosen = decision
			path := linux.Block
			switch {
			case chosen.Action == routing.Route && chosen.Exit == "a":
				path = linux.ExitA
			case chosen.Action == routing.Route && chosen.Exit == "b":
				path = linux.ExitB
			case chosen.Action != routing.Block:
				t.Fatal("unexpected direct route")
			}
			entries = append(entries, linux.Entry{Ingress: c.Interface, Protocol: proto, Source: flow.Src, Destination: flow.Dst, Port: flow.DstPort, Path: path})
		}
	}
	return launchPolicy{Root: root, Peer: netapi.Peer{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), PID: int32(os.Getpid())}, Policy: policy.Digest(), Window: netapi.Window{From: seen, Until: health.Until}, Entries: entries, Authority: netapi.Authority{Enabled: true, Peer: netapi.Owner, Supported: netapi.Linux | netapi.IPv4 | netapi.IPv6 | netapi.Conntrack | netapi.NAT, OperationID: fmt.Sprintf("dual-%d", epoch), CorrelationID: "failover", Epoch: epoch, Generation: epoch}}, chosen
}

// Probe a 1380-byte IP packet without fragmentation. The far end
// acknowledges the length it actually received rather than echoing it.
const dualSize = `
import socket, sys
ipv4=sys.argv[1]=="4"
size=1352 if ipv4 else 1332
with socket.socket(socket.AF_INET if ipv4 else socket.AF_INET6,socket.SOCK_DGRAM) as s:
    s.settimeout(2)
    s.setsockopt(socket.IPPROTO_IP if ipv4 else socket.IPPROTO_IPV6,10 if ipv4 else 23,2)
    s.connect(("198.51.100.10" if ipv4 else "2001:db8:100::10",18080))
    s.sendall(b"size"+bytes(size-4))
    if s.recv(64).split(b"@")[0] != (sys.argv[2]+str(size)).encode():
        raise RuntimeError("unexpected MTU response")
`

const dualAccess = `
import socket
with socket.create_connection(("10.2.0.1",19001),timeout=2) as c:
    data=b"0123456789abcdef01234567"
    c.sendall(data)
    if c.makefile("rb").read(24)!=data: raise RuntimeError("no independent access")
`

func TestDualTunnelFailover(t *testing.T) {
	if os.Getenv("VG_LAB_DUAL") != "1" {
		t.Skip("requires isolated two-tunnel harness")
	}
	ctx := t.Context()
	var ns syscall.Stat_t
	if err := syscall.Stat("/proc/thread-self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	c := lf.FeedConfig{NetNS: ns.Ino, Stream: uint64(time.Now().UnixNano()), Scope: "home", Ingress: "lan", Interface: "vglan", Zone: 23, Clients: []netip.Addr{netip.MustParseAddr("10.1.0.2"), netip.MustParseAddr("fd00:1::2")}, Tunnels: map[string]lf.Endpoint{}}
	var nodes [4]string
	for i, id := range []string{"LAN", "ADMIN", "A", "B"} {
		nodes[i] = os.Getenv("VG_LAB_" + id)
		if n, err := strconv.Atoi(nodes[i]); err != nil || n < 2 {
			t.Fatal("invalid namespace")
		}
		if i >= 2 {
			name := strings.ToLower(id)
			c.Tunnels[name] = lf.Endpoint{Peer: lf.Peer{Device: "vgout" + name, PublicKey: os.Getenv("VG_LAB_KEY_" + id)}, Echo: netip.MustParseAddrPort(fmt.Sprintf("10.%d.0.2:19001", i+1))}
		}
	}
	for _, item := range c.Tunnels {
		link, err := net.InterfaceByName(item.Peer.Device)
		if err != nil || link.MTU != 1380 {
			t.Fatal("unexpected tunnel MTU", err)
		}
	}
	sensor := os.Getenv("VG_LAB_SENSOR")
	if !c.Valid() || !filepath.IsAbs(sensor) {
		t.Fatal("invalid inventory")
	}
	cmd := exec.CommandContext(ctx, sensor, "--lab")
	cmd.Stderr = os.Stderr
	w, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	if err = json.NewEncoder(w).Encode(c); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(out)
	root := updateDir(t)
	var prev [2]trafficCounts
	run := func(pid string, args ...string) string {
		t.Helper()
		res, err := exec.CommandContext(ctx, "/usr/bin/nsenter", append([]string{"-t", pid, "-n"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatal("isolated command", err, string(res))
		}
		return strings.TrimSpace(string(res))
	}
	var monitor routebridge.TunnelMonitor
	var confirmAfter time.Time
	for step, want := range []string{"a", "b", "", "", "a"} {
		switch step {
		case 1, 2:
			// Leave the tunnel and its fresh handshake intact. Only the peer
			// endpoint fails. An independent echo is required to detect this.
			run(nodes[step+1], "/usr/sbin/nft", "add table inet outage; add chain inet outage input {type filter hook input priority 5; policy accept;}; add rule inet outage input tcp dport 19001 drop")
		case 3:
			run(nodes[2], "/usr/sbin/nft", "delete table inet outage")
		case 4:
			time.Sleep(time.Until(confirmAfter))
		}
		if _, err = fmt.Fprintln(w, "sample"); err != nil {
			t.Fatal(err)
		}
		f, err := lf.ReadFeed(r)
		if err != nil || !reflect.DeepEqual(f.Config, c) || f.Sequence != uint64(step+1) || f.Journal.Stream != c.Stream || f.Journal.Overflow || f.Journal.Through != 0 || f.Conntrack != "" {
			t.Fatal("sensor", step, err)
		}
		cfg, d := dualPlan(t, root, &monitor, f, time.Now().Unix())
		if step == 3 {
			if !f.Probes["a"].Reachable {
				t.Fatal("missing initial recovery probe")
			}
			confirmAfter = time.Unix(cfg.Window.From+2, 0)
		}
		if d.Exit != want || want == "" && d.Action != routing.Block {
			t.Fatal("selection", step, d, f.Probes)
		}
		worker := launchLab(t, cfg, false)
		if reply, e := worker.Execute(ctx, worker.Apply); e != nil || reply.Status != "executed" {
			t.Fatal("apply", step, e)
		}
		for _, family := range []string{"4", "6"} {
			if want != "" {
				run(nodes[0], "/usr/bin/python3", "-I", "-c", dualSize, family, strings.ToUpper(want))
			}
			for _, proto := range []string{"tcp", "udp"} {
				timeout, expected := "2", "blocked"
				if want != "" {
					expected = strings.ToUpper(want) + "probe@fd00:1::2"
					if family == "4" {
						expected = strings.ToUpper(want) + "probe@" + map[string]string{"a": "10.3.0.1", "b": "10.4.0.1"}[want]
					}
				} else {
					timeout = "0.35"
				}
				got := run(nodes[0], "/usr/bin/python3", "-I", "-c", sendPacket, proto, timeout, family)
				if got != expected {
					t.Fatal(step, proto, family, got, expected)
				}
			}
		}
		for i, node := range nodes[2:] {
			counts, e := countTraffic(ctx, node)
			if e != nil {
				t.Fatal(e)
			}
			if e = checkTraffic(prev[i], counts, want == []string{"a", "b"}[i]); e != nil {
				t.Fatal(step, i, e)
			}
			prev[i] = counts
		}
		if step == 2 {
			worker.crash(t)
			run(nodes[1], "/usr/bin/python3", "-I", "-c", dualAccess)
			worker = launchLab(t, cfg, false)
		}
		worker.release(t)
		run(nodes[1], "/usr/bin/python3", "-I", "-c", dualAccess)
		t.Logf("epoch=%d action=%s exit=%s reason=%s independent-echo=ok", f.Sequence, d.Action, d.Exit, d.Reason)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

// Drive the same IPv4/IPv6 packet projection without network privileges.
// A flapping primary must not dislodge B or create a direct route.
func TestDualTunnelRecovery(t *testing.T) {
	var monitor routebridge.TunnelMonitor
	const key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	c := lf.FeedConfig{Scope: "home", Interface: "vglan", Clients: []netip.Addr{
		netip.MustParseAddr("10.1.0.2"), netip.MustParseAddr("fd00:1::2"),
	}, Tunnels: map[string]lf.Endpoint{
		"a": {Peer: lf.Peer{Device: "wg1", PublicKey: key}},
		"b": {Peer: lf.Peer{Device: "wg2", PublicKey: key}},
	}}
	ok := lf.Probe{LinkUp: true, RouteReady: true, Reachable: true}
	down := ok
	down.Reachable = false
	for i, tc := range []struct {
		a, b lf.Probe
		path linux.Path
	}{
		{ok, ok, linux.ExitA},
		{down, ok, linux.ExitB},
		{ok, ok, linux.ExitB},
		{down, ok, linux.ExitB},
		{ok, ok, linux.ExitB},
		{ok, down, linux.Block},
		{ok, down, linux.ExitA},
	} {
		now := int64(1000 + i)
		f := lf.Feed{Config: c, Sequence: uint64(i + 1), Journal: lf.Journal{UntilMS: now * 1000},
			LatestHandshakes: "wg1\t" + key + "\t990\nwg2\t" + key + "\t990\n",
			Probes:           map[string]lf.Probe{"a": tc.a, "b": tc.b}}
		plan, _ := dualPlan(t, "", &monitor, f, now)
		if len(plan.Entries) != 4 || plan.Window.From != now || plan.Window.Until != now+10 {
			t.Fatal(i, plan)
		}
		for _, entry := range plan.Entries {
			if entry.Path != tc.path {
				t.Fatal(i, entry)
			}
		}
	}
}
