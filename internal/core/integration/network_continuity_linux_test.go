package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"vpnguard/internal/core/routing"
	"vpnguard/internal/executor/linux"
	"vpnguard/internal/netapi"
)

// The two clients emit numbered probes across the entire handoff. Count
// packets at the client and the exit (not echoed replies). A dropped reply
// or a failed TCP handshake must not hide a forbidden forward.
const continuitySender = `
import errno,socket,sys,time
n=0
while n<10000:
    n+=1
    for family,host in ((socket.AF_INET,"198.51.100.10"),(socket.AF_INET6,"2001:db8:100::10")):
        for port in (18080,18081):
            with socket.socket(family,socket.SOCK_DGRAM) as s:
                s.sendto(n.to_bytes(8,"big"),(host,port))
            with socket.socket(family,socket.SOCK_STREAM) as s:
                s.setblocking(False)
                if s.connect_ex((host,port)) not in (0,errno.EINPROGRESS):
                    raise RuntimeError("connect failed")
    time.sleep(.015)
raise RuntimeError("probe budget exhausted")
`

type trafficCounts [8]int64

func countTraffic(ctx context.Context, pid string) (trafficCounts, error) {
	var result trafficCounts
	out, err := exec.CommandContext(ctx, "/usr/bin/nsenter", "-t", pid, "-n", "/usr/sbin/nft", "-j", "list", "chain", "inet", "vg_counts", "probe").Output()
	if err != nil {
		return result, err
	}
	var body struct {
		Nftables []struct {
			Rule *struct {
				Expr []struct{ Counter *struct{ Packets int64 } }
			}
		}
	}
	if err = json.Unmarshal(out, &body); err != nil {
		return result, err
	}
	n := 0
	for _, row := range body.Nftables {
		if row.Rule == nil {
			continue
		}
		for _, e := range row.Rule.Expr {
			if e.Counter != nil {
				if n == len(result) {
					return result, fmt.Errorf("extra packet counter")
				}
				result[n] = e.Counter.Packets
				n++
			}
		}
	}
	if n != len(result) {
		return result, fmt.Errorf("only %d packet counters", n)
	}
	return result, nil
}

// The first four counters cover permitted port 18080 on both families,
// the next four cover 18081, denied by both plans.
func checkTraffic(before, after trafficCounts, allow bool) error {
	for i, c := range after {
		if c < before[i] || (allow && i < 4) != (c > before[i]) {
			return fmt.Errorf("unexpected packet count %d: %v -> %v, permitted=%v", i, before, after, allow)
		}
	}
	return nil
}

func TestContinuityCounters(t *testing.T) {
	var zero trafficCounts
	normal := trafficCounts{1, 2, 3, 4}
	if checkTraffic(zero, normal, true) != nil || checkTraffic(normal, normal, false) != nil {
		t.Fatal("valid counters rejected")
	}
	for i := range normal {
		wrong := normal
		if i < 4 {
			wrong[i] = 0
		} else {
			wrong[i]++
		}
		if checkTraffic(zero, wrong, true) == nil {
			t.Fatal("missing or forbidden traffic accepted", i)
		}
	}
	if checkTraffic(normal, zero, false) == nil || checkTraffic(zero, normal, false) == nil {
		t.Fatal("counter reset or leak accepted")
	}
}

func TestGuardedContinuity(t *testing.T) {
	if os.Getenv("VG_LAB_CONTINUITY") != "1" {
		t.Skip("requires isolated packet harness")
	}
	ctx := t.Context()
	var nodes [4]string
	for i, name := range []string{"LAN", "WG", "A", "B"} {
		nodes[i] = os.Getenv("VG_LAB_" + name)
		if pid, e := strconv.Atoi(nodes[i]); e != nil || pid <= 1 {
			t.Fatal("missing peer", name)
		}
	}
	var programs [2]linux.Program
	for i := range programs {
		var entries []linux.Entry
		for j, ingress := range []string{"vglan", "vgwg"} {
			for _, pair := range [][2]string{{fmt.Sprintf("10.%d.0.2", j+1), "198.51.100.10"}, {fmt.Sprintf("fd00:%d::2", j+1), "2001:db8:100::10"}} {
				for _, proto := range []string{"tcp", "udp"} {
					entries = append(entries, linux.Entry{Ingress: ingress, Protocol: proto, Source: netip.MustParseAddr(pair[0]), Destination: netip.MustParseAddr(pair[1]), Port: 18080, Path: linux.ExitB})
				}
			}
		}
		now := time.Now().Unix()
		var err error
		programs[i], err = linux.CompileGuarded([32]byte{byte(i + 1)}, 1, uint64(i+1), netapi.Window{From: now, Until: now + 60}, entries)
		if err != nil {
			t.Fatal(err)
		}
	}
	start := func(i int) (*linux.Executor, netapi.Command) {
		now := time.Now().Unix()
		open, apply, undo := labCommands(t, programs[i], routing.Fence{Epoch: 1, Generation: uint64(i + 1)}, now+45)
		e := open()
		if r, err := e.Execute(ctx, apply); err != nil || r.Status != "executed" {
			t.Fatal("activate", r, err)
		}
		return e, undo
	}
	e, undo := start(0)
	for _, pid := range nodes[:2] {
		sender := exec.CommandContext(ctx, "/usr/bin/nsenter", "-t", pid, "-n", "/usr/bin/python3", "-I", "-c", continuitySender)
		sender.Stderr = os.Stderr
		if err := sender.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := sender.Process.Kill(); err != nil {
				t.Error("probe process stopped", err)
			}
			sender.Wait()
		}()
	}
	var prev [4]trafficCounts
	measure := func(phase string, active bool) {
		t.Helper()
		time.Sleep(160 * time.Millisecond)
		for i, node := range nodes {
			got, err := countTraffic(ctx, node)
			if err != nil {
				t.Fatal(phase, err)
			}
			if i < 2 {
				for j, c := range got {
					if c <= prev[i][j] {
						t.Fatalf("generator %d silent in %s: %v -> %v", i, phase, prev[i], got)
					}
				}
			} else if err = checkTraffic(prev[i], got, i == 3 && active); err != nil {
				t.Fatal(phase, i, err)
			}
			t.Logf("%s peer=%d counters=%v", phase, i, got)
			prev[i] = got
		}
	}
	measure("before", true)
	if r, err := e.Execute(ctx, undo); err != nil || r.Status != "executed" {
		t.Fatal("compensation", r, err)
	}
	if err := e.Revoke(); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	// Discard only the allowed in-flight probes to B. The denied counters
	// and exit A must remain unchanged, including throughout compensation.
	drain, err := countTraffic(ctx, nodes[3])
	if err != nil {
		t.Fatal(err)
	}
	copy(prev[3][:4], drain[:4])
	measure("guarded", false)
	second, _ := start(1)
	defer second.Close()
	measure("after", true)
}
