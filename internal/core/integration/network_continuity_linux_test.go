package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"vpnguard/internal/core/netrecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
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

// The host supplies the exact staged object over a private pipe. Pin both
// endpoints on each connection, including after process replacement.
type launchPolicy struct {
	Root, Socket string
	Peer         netapi.Peer
	Policy       [32]byte
	Authority    netapi.Authority
	Window       netapi.Window
	Entries      []linux.Entry
}

type labProcess struct {
	netapi.Client
	cmd    *exec.Cmd
	input  io.WriteCloser
	output *bufio.Reader
}

func launchLab(t *testing.T, c launchPolicy, refuse bool) *labProcess {
	t.Helper()
	bin := os.Getenv("VG_LAB_EXECUTOR")
	if !filepath.IsAbs(bin) {
		t.Fatal("missing standalone executor")
	}
	c.Socket = filepath.Join(updateDir(t), "n")
	cmd := exec.CommandContext(t.Context(), bin, "--lab")
	if refuse {
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = bytes.NewReader(append(raw, '\n'))
		out, err := cmd.Output()
		var status *exec.ExitError
		if !errors.As(err, &status) || status.ExitCode() != 1 || len(out) != 0 {
			t.Fatalf("unexpected grant %s %v", out, err)
		}
		return nil
	}
	p, err := linux.CompileGuarded(c.Policy, c.Authority.Epoch, c.Authority.Generation, c.Window, c.Entries)
	if err != nil {
		t.Fatal(err)
	}
	command := func(phase netapi.Phase) netapi.Command {
		q, err := p.Plan(phase).Command(c.Authority.OperationID, c.Authority.CorrelationID, time.Unix(c.Window.Until, 0))
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	client := netapi.Client{Socket: c.Socket, Server: c.Peer, Apply: command(netapi.Apply), Compensate: command(netapi.Compensate)}
	w, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	r, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	client.Server.PID = int32(cmd.Process.Pid)
	out := bufio.NewReader(r)
	if err = json.NewEncoder(w).Encode(c); err != nil {
		t.Fatal(err)
	}
	if line, err := out.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal("launch", line, err)
	}
	return &labProcess{client, cmd, w, out}
}

func (e *labProcess) release(t *testing.T) {
	t.Helper()
	if r, err := e.Execute(t.Context(), e.Compensate); err != nil || r.Status != "executed" {
		t.Fatal("compensation", r, err)
	}
	e.finish(t)
}
func (e *labProcess) finish(t *testing.T) {
	t.Helper()
	if _, err := io.WriteString(e.input, "release\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := e.output.ReadString('\n'); err != nil || line != "released\n" {
		t.Fatal("release", line, err)
	}
	if err := e.cmd.Wait(); err != nil {
		t.Fatal(err)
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
	root := updateDir(t)
	var programs [2]launchPolicy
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
		epoch := uint64(i + 1)
		programs[i] = launchPolicy{Root: root, Peer: netapi.Peer{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), PID: int32(os.Getpid())},
			Policy: [32]byte{byte(epoch)}, Window: netapi.Window{From: now, Until: now + 60}, Entries: entries,
			Authority: netapi.Authority{Enabled: true, Peer: netapi.Owner, Supported: netapi.Linux | netapi.IPv4 | netapi.IPv6 | netapi.Conntrack | netapi.NAT, OperationID: fmt.Sprintf("handoff-%d", epoch), CorrelationID: "session", Epoch: epoch, Generation: epoch}}
	}
	start := func(i int) *labProcess {
		e := launchLab(t, programs[i], false)
		if r, err := e.Execute(ctx, e.Apply); err != nil || r.Status != "executed" {
			t.Fatal("activate", r, err)
		}
		return e
	}
	e := start(0)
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
	launchLab(t, programs[1], true)
	failure := time.Now()
	e.crash(t)
	launchLab(t, programs[1], true)
	measure("without-worker", true)
	// A launcher may replace the dead Core. The old PID must then be
	// rejected even with the right UID, GID, operation and socket path.
	replacement := programs[0]
	peerPID, _ := strconv.Atoi(nodes[0])
	replacement.Peer.PID = int32(peerPID)
	other := launchLab(t, replacement, false)
	if _, err := other.Inspect(ctx, other.Apply.OperationID, netapi.Apply); !errors.Is(err, netapi.ErrTransport) {
		t.Fatal("old client accepted", err)
	}
	other.crash(t)
	e = launchLab(t, programs[0], false)
	receipt, err := e.Inspect(ctx, e.Apply.OperationID, netapi.Apply)
	if err != nil || receipt.Status != "executed" {
		t.Fatal("restart", receipt, err)
	}
	if replay, err := e.Recover(ctx, e.Apply); err != nil || replay != receipt {
		t.Fatal("replay", replay, err)
	}
	t.Logf("crash to confirmed read-back including packet observation: %v", time.Since(failure))
	e.release(t)
	launchLab(t, programs[0], true)
	// Discard only the allowed in-flight probes to B. The denied counters
	// and exit A must remain unchanged, including throughout compensation.
	drain, err := countTraffic(ctx, nodes[3])
	if err != nil {
		t.Fatal(err)
	}
	copy(prev[3][:4], drain[:4])
	measure("guarded", false)
	rehearseJournal(t, programs[1], measure)
	drain, err = countTraffic(ctx, nodes[3])
	if err != nil {
		t.Fatal(err)
	}
	copy(prev[3][:4], drain[:4])
	measure("released", false)
}

// Drop the Core-side result only after the actual remote operation. A second
// process must discover the successful write from both journals and Linux.
type lostLabReply struct{ netapi.Client }

func (b lostLabReply) Execute(ctx context.Context, q netapi.Command) (netapi.Receipt, error) {
	if _, err := b.Client.Execute(ctx, q); err != nil {
		return netapi.Receipt{}, err
	}
	return netapi.Receipt{}, netapi.ErrTransport
}

func (e *labProcess) crash(t *testing.T) {
	t.Helper()
	if err := e.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := e.cmd.Wait(); err == nil {
		t.Fatal("executor did not crash")
	}
	if _, err := e.Inspect(t.Context(), e.Apply.OperationID, netapi.Apply); !errors.Is(err, netapi.ErrTransport) {
		t.Fatal("lost socket", err)
	}
}

func rehearseJournal(t *testing.T, c launchPolicy, measure func(string, bool)) {
	t.Helper()
	ctx := t.Context()
	file := filepath.Join(updateDir(t), "core.db")
	db, err := store.Create(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			db.Close()
		}
	}()
	a := c.Authority
	p, err := linux.CompileGuarded(c.Policy, a.Epoch, a.Generation, c.Window, c.Entries)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Unix(c.Window.Until, 0).UTC()
	q := op.Request{Key: op.Key{Actor: "admin", Scope: "lab", Token: "handoff"}, Deadline: until}
	target, err := json.Marshal(c.Entries)
	if err != nil {
		t.Fatal(err)
	}
	plan := op.Plan{Epoch: int64(a.Epoch), Generation: int64(a.Generation), Resources: []string{"lab-route", "lab-rule", "lab-nft", "lab-marks"}, Previous: []byte("forward-guard"), Target: target}
	if err = db.InitScope(ctx, q.Scope, plan.Previous); err != nil {
		t.Fatal(err)
	}
	r, created, err := netrecovery.Admit(ctx, db, q, plan, p.Plan(netapi.Apply), p.Plan(netapi.Compensate), a.CorrelationID, until)
	if err != nil || !created {
		t.Fatal("admit", err)
	}
	c.Authority.OperationID = r.ID
	worker := launchLab(t, c, false)
	verify := func(ctx context.Context, probe recovery.Probe) (op.Evidence, error) {
		if probe.ID != r.ID || probe.Epoch != plan.Epoch || probe.Generation != plan.Generation || worker.cmd.ProcessState != nil {
			return op.Evidence{}, op.ErrConflict
		}
		phase, err := linux.ObserveGuardedLab(ctx, p)
		if err != nil {
			return op.Evidence{}, err
		}
		state := plan.Previous
		if phase == netapi.Apply {
			state = plan.Target
		}
		return op.Evidence{ID: r.ID, Epoch: plan.Epoch, Generation: plan.Generation, Fenced: true, Verified: true, Recorded: time.Now(), Expires: until, Digest: op.Digest(state)}, nil
	}
	coordinator := netrecovery.Coordinator{Journal: db, Broker: lostLabReply{worker.Client}, Verify: verify}
	if got, e := coordinator.Dispatch(ctx, r.ID); !errors.Is(e, netapi.ErrTransport) || got.Terminal() {
		t.Fatal("lost reply", got.Phase, e)
	}
	measure("after", true)
	worker.crash(t)
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	db, err = store.Open(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	worker = launchLab(t, c, false)
	coordinator.Journal, coordinator.Broker = db, worker.Client
	got, err := coordinator.Resume(ctx, r.ID, true)
	if err != nil || got.Phase != op.Compensated {
		t.Fatal("resume", got.Phase, err)
	}
	t.Logf("SQLite reopen, remote inspection and verified undo: %v", time.Since(start))
	// Crash after compensation but before release. A terminal Core record
	// cannot substitute for proving the actual guard to the new worker.
	worker.crash(t)
	worker = launchLab(t, c, false)
	worker.finish(t)
}
