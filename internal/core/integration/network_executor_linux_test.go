package integration

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
	"vpnguard/internal/executor/linux"
	"vpnguard/internal/netapi"
)

// The harness assigns one home profile to LAN and WG, then moves WG
// to a second independent profile with its own tcp/udp and DNS decisions.
func labPolicy(t *testing.T, split bool, tcpDeadline int64) (func() *linux.Executor, netapi.Command, netapi.Command, routing.Frame) {
	t.Helper()
	now := time.Now().Unix()
	members := []routing.Member{{Client: "one", Ingress: "lan"}, {Client: "two", Ingress: "wg"}}
	destinations := []netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8:100::10")}
	var candidates []routing.Candidate
	answerEnd := now + 60
	if tcpDeadline != 0 {
		answerEnd = tcpDeadline
	}
	home := routing.Fence{Scope: "home", Base: 1, Generation: 2, Epoch: 1}
	other := home
	other.Scope = "work"
	if split {
		home.Generation++
		other.Generation++
	}
	profile := func(f routing.Fence, ms []routing.Member, exit string) routing.Candidate {
		c := routing.Candidate{Fence: f, Members: ms, Default: routing.Target{Action: routing.Block}}
		for i, dst := range destinations {
			suffix := strconv.Itoa(i)
			src := netip.IPv4Unspecified()
			if i == 1 {
				src = netip.IPv6Unspecified()
			}
			web := routing.Rule{ID: "web" + suffix, Source: "manual", Priority: 1, Domain: "lab.example", Protocol: "tcp", Direction: "out", Src: netip.PrefixFrom(src, 0), Dst: netip.PrefixFrom(dst, dst.BitLen()), FirstPort: 18080, LastPort: 18080, Target: routing.Target{Action: routing.Route, Exit: exit}}
			c.Rules = append(c.Rules, web)
			for _, m := range ms {
				c.Answers = append(c.Answers, routing.Answer{Scope: f.Scope, Member: m, Generation: f.Generation, Producer: "dns", Name: "lab.example", Address: dst, Observed: now, Expires: answerEnd})
			}
			if f == home {
				udp := web
				udp.ID = "voice" + suffix
				udp.Protocol = "udp"
				udp.Domain = ""
				udp.Target.Exit = "a"
				c.Rules = append(c.Rules, udp)
			}
		}
		return c
	}
	if split {
		candidates = []routing.Candidate{profile(home, members[:1], "b"), profile(other, members[1:], "a")}
	} else {
		candidates = []routing.Candidate{profile(home, members, "b")}
	}
	profiles, err := routing.CompileProfiles(candidates)
	if err != nil {
		t.Fatal(err)
	}
	var entries []linux.Entry
	var digests []byte
	for _, c := range candidates {
		p, err := routing.Compile(c)
		if err != nil {
			t.Fatal(err)
		}
		sum := p.Digest()
		digests = append(digests, sum[:]...)
		for _, m := range c.Members {
			for _, dst := range destinations {
				for _, proto := range []string{"tcp", "udp"} {
					src := netip.MustParseAddr("10.1.0.2")
					if m.Ingress == "wg" {
						src = netip.MustParseAddr("10.2.0.2")
					}
					if dst.Is6() {
						src = netip.MustParseAddr("fd00:1::2")
						if m.Ingress == "wg" {
							src = netip.MustParseAddr("fd00:2::2")
						}
					}
					f := routing.Flow{Member: m, Direction: "out", Protocol: proto, Src: src, Dst: dst, DstPort: 18080}
					d, err := profiles.PreviewAt(c.Fence, f, map[string]bool{"a": true, "b": true}, now)
					if err != nil {
						t.Fatal(err)
					}
					path := linux.Block
					switch {
					case d.Action == routing.Block:
					case d.Action == routing.Route && d.Exit == "a":
						path = linux.ExitA
					case d.Action == routing.Route && d.Exit == "b":
						path = linux.ExitB
					default:
						t.Fatal("unsupported decision", d)
					}
					var until int64
					if path != linux.Block {
						until = p.NextFlowChange(f, now)
					}
					entries = append(entries, linux.Entry{Until: until, Ingress: "vg" + m.Ingress, Source: src, Destination: dst, Protocol: proto, Port: f.DstPort, Path: path})
				}
			}
		}
	}
	w := netapi.Window{From: now, Until: now + 60}
	p, err := linux.Compile(sha256.Sum256(digests), home.Epoch, home.Generation, w, entries)
	if err != nil {
		t.Fatal(err)
	}
	open, apply, undo := labCommands(t, p, home, w.Until)
	return open, apply, undo, routing.Frame{Sequence: 1, Policies: profiles, Active: routing.ActivePolicy{Fence: home, From: w.From, Until: w.Until, Up: map[string]bool{"a": true, "b": true}}}
}

func labCommands(t *testing.T, p linux.Program, home routing.Fence, deadline int64) (func() *linux.Executor, netapi.Command, netapi.Command) {
	t.Helper()
	a := netapi.Authority{Enabled: true, Peer: netapi.Owner, Supported: netapi.Linux | netapi.IPv4 | netapi.IPv6 | netapi.Conntrack | netapi.NAT, OperationID: "packet-" + strconv.FormatUint(home.Generation, 10), CorrelationID: "session", Epoch: home.Epoch, Generation: home.Generation}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	open := func() *linux.Executor {
		e, err := linux.OpenLab(p, a, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e.Close() })
		return e
	}
	command := func(phase netapi.Phase) netapi.Command {
		q, err := p.Plan(phase).Command(a.OperationID, a.CorrelationID, time.Unix(deadline, 0))
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	return open, command(netapi.Apply), command(netapi.Compensate)
}

const sendPacket = `
import socket, sys
family,addr=(socket.AF_INET,"198.51.100.10") if sys.argv[3]=="4" else (socket.AF_INET6,"2001:db8:100::10")
with socket.socket(family,type=socket.SOCK_STREAM if sys.argv[1]=="tcp" else socket.SOCK_DGRAM) as sock:
    sock.settimeout(float(sys.argv[2]))
    try:
        sock.connect((addr,18080))
        sock.sendall(b"probe")
        print(sock.recv(32).decode())
    except TimeoutError:
        print("blocked")
`

func TestLabProjection(t *testing.T) {
	for _, split := range []bool{false, true} {
		_, apply, undo, _ := labPolicy(t, split, 0)
		if apply.Validate() != nil || undo.Validate() != nil || apply.PlanDigest == undo.PlanDigest {
			t.Fatal("unstaged lab policy")
		}
	}
}

func TestIsolatedPolicyPackets(t *testing.T) {
	lan, wg := os.Getenv("VG_LAB_LAN"), os.Getenv("VG_LAB_WG")
	if lan == "" && wg == "" {
		t.Skip("requires tools/corecheck/check_network_executor.py inside unshare --net")
	}
	for _, pid := range []string{lan, wg} {
		if i, err := strconv.Atoi(pid); err != nil || i <= 1 {
			t.Fatal("invalid client namespace")
		}
	}
	ctx := t.Context()
	probe := func(pid, proto, label string, nat bool) {
		t.Helper()
		timeout := "4"
		if label == "blocked" {
			timeout = "0.8"
		}
		for _, family := range []string{"4", "6"} {
			want := label
			if label != "blocked" {
				subnet := "1"
				if pid == wg {
					subnet = "2"
				}
				peer := "fd00:" + subnet + "::2"
				if family == "4" {
					if nat {
						subnet = map[string]string{"A": "3", "B": "4"}[label]
					}
					peer = "10." + subnet + ".0.2"
					if nat {
						peer = "10." + subnet + ".0.1"
					}
				}
				want += "probe@" + peer
			}
			out, err := exec.CommandContext(ctx, "/usr/bin/nsenter", "-t", pid, "-n", "/usr/bin/python3", "-I", "-c", sendPacket, proto, timeout, family).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != want {
				t.Fatalf("pid=%s ipv%s %s want %s, got %q %v", pid, family, proto, want, out, err)
			}
		}
	}
	// Read only. Never flush connection state, even on compensation.
	checkMark := func(family, source, reply string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/usr/sbin/conntrack", "-L", "-f", family, "-p", "tcp", "--mark", "102", "--orig-src", source, "--dport", "18080").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "dst="+reply+" ") || !strings.Contains(string(out), "mark=102 ") {
			t.Fatalf("conntrack %s %s: %v %.400s", family, source, err, out)
		}
	}
	route := func(verb string) {
		for _, f := range []struct{ family, via string }{{"-4", "10.4.0.2"}, {"-6", "fd00:4::2"}} {
			out, err := exec.CommandContext(ctx, "/usr/sbin/ip", f.family, "route", verb, "table", "102", "default", "via", f.via, "dev", "vgoutb").CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
		}
	}
	run := func(e *linux.Executor, q netapi.Command) {
		t.Helper()
		r, err := e.Execute(ctx, q)
		if err != nil || r.Validate(q) != nil || r.Status != "executed" {
			t.Fatalf("phase %s status %s code %s: %v", q.Phase, r.Status, r.Error, err)
		}
		if got, err := e.Inspect(context.Background(), q.OperationID, q.Phase); err != nil || got != r {
			t.Fatal("independent read-back", err)
		}
	}
	var keepLAN, retireWG func(string) []routing.Sample
	var observed routing.Frame
	for _, split := range []bool{false, true} {
		open, apply, undo, active := labPolicy(t, split, 0)
		e := open()
		for _, pid := range []string{lan, wg} {
			probe(pid, "tcp", "A", false)
			probe(pid, "udp", "A", false)
		}
		stale := apply
		stale.Epoch++
		if _, err := e.Execute(ctx, stale); err != netapi.ErrDenied {
			t.Fatal("stale epoch", err)
		}
		run(e, apply)
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		e = open()
		run(e, apply)
		if !split {
			keepLAN, retireWG = holdSockets(t, lan), holdSockets(t, wg)
		}
		keepLAN("BABA")
		if split {
			retireWG("----")
		} else {
			retireWG("BABA")
		}
		probe(lan, "tcp", "B", true)
		checkMark("ipv4", "10.1.0.2", "10.4.0.1")
		checkMark("ipv6", "fd00:1::2", "fd00:1::2")
		probe(lan, "udp", "A", true)
		if split {
			probe(wg, "tcp", "A", true)
			probe(wg, "udp", "blocked", true)
		} else {
			probe(wg, "tcp", "B", true)
			probe(wg, "udp", "A", true)
		}
		route("del")
		if _, err := e.Execute(ctx, undo); err == nil {
			t.Fatal("compensated drift")
		}
		probe(lan, "tcp", "blocked", true)
		route("add")
		probe(lan, "tcp", "B", true)
		if split {
			observed = active
			observed.Samples = keepLAN("BABA")
		}
		run(e, undo)
		probe(lan, "tcp", "A", false)
		probe(wg, "tcp", "A", false)
		probe(wg, "udp", "A", false)
		if _, err := e.Execute(ctx, apply); err != netapi.ErrConflict {
			t.Fatal("replayed after undo", err)
		}
	}
	// Replay the tracker snapshot against the same profile. No static
	// wildcard selectors: only the four observed sockets can still pass.
	observedLab(t, observed, func(p linux.Program) {
		open, apply, undo := labCommands(t, p, observed.Active.Fence, observed.Active.Until)
		e := open()
		run(e, apply)
		keepLAN("BABA")
		probe(lan, "tcp", "blocked", true)
		probe(lan, "udp", "blocked", true)
		keepLAN("BABA")
		run(e, undo)
	})
	// Revoke only TCP without any intervention by the host. A surviving
	// UDP socket proves the timeout wasn't caused by a broken lab.
	until := time.Now().Unix() + 5
	open, apply, undo, frame := labPolicy(t, false, until)
	e := open()
	run(e, apply)
	frame.Samples = keepLAN("BABA")
	if time.Now().Unix() >= until {
		t.Fatal("missed pre-expiry measurement")
	}
	watchLabTTL(t, frame, until)
	keepLAN("-A-A")
	probe(lan, "tcp", "blocked", true)
	probe(lan, "udp", "A", true)
	run(e, undo)
}

func observedLab(t *testing.T, frame routing.Frame, check func(linux.Program)) {
	t.Helper()
	m := routing.Member{Client: "one", Ingress: "lan"}
	bindings := []routebridge.Binding{{Member: m, Source: netip.MustParseAddr("10.1.0.2")}, {Member: m, Source: netip.MustParseAddr("fd00:1::2")}}
	in := routebridge.Input{Frame: frame}
	for _, s := range frame.Samples {
		o := s.Observation
		c := o.Connection
		c.Flow.Class = "media"
		in.Classes = append(in.Classes, routebridge.Evidence{Producer: "classifier", Fence: frame.Active.Fence, Serial: s.Serial, Connection: c, Seen: o.Seen, Until: o.Until})
	}
	input := make(chan routebridge.Input, 1)
	input <- in
	close(input)
	var issued, reset bool
	err := routebridge.Run(t.Context(), frame.Active.Fence, "classifier", bindings, input, func(_ context.Context, u routebridge.Update) error {
		if u.Review.Reset {
			reset = u.DenyAll
			return nil
		}
		if issued || u.DenyAll || len(u.Review.Changes) != len(frame.Samples) {
			t.Fatal("invalid observed projection")
		}
		issued = true
		check(u.Program)
		return nil
	})
	if err != nil || !issued || !reset {
		t.Fatal("observed projection", issued, reset, err)
	}
}

func TestObservedLabProjection(t *testing.T) {
	_, _, _, frame := labPolicy(t, true, 0)
	flow := routing.Flow{Member: routing.Member{Client: "one", Ingress: "lan"}, Direction: "out", Protocol: "tcp", Src: netip.MustParseAddr("10.1.0.2"), Dst: netip.MustParseAddr("198.51.100.10"), DstPort: 18080}
	o := routing.ConnectionObservation{Connection: routing.Connection{ID: "first", SrcPort: 45000, Flow: flow}, Actual: routing.Route, Exit: "b", Seen: frame.Active.From, Until: frame.Active.Until}
	frame.Samples = []routing.Sample{{Serial: 1, Observation: o}}
	observedLab(t, frame, func(p linux.Program) {
		_, apply, undo := labCommands(t, p, frame.Active.Fence, frame.Active.Until)
		if apply.Validate() != nil || undo.Validate() != nil || apply.PlanDigest == undo.PlanDigest {
			t.Fatal("invalid observed plan")
		}
	})
}
