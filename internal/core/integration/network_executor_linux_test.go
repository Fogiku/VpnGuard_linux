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

	"vpnguard/internal/core/routing"
	"vpnguard/internal/executor/linux"
	"vpnguard/internal/netapi"
)

// The harness assigns one home profile to LAN and WG, then moves WG
// to a second independent profile with its own tcp/udp and DNS decisions.
func labPolicy(t *testing.T, split bool) (*linux.Executor, netapi.Command, netapi.Command) {
	t.Helper()
	now := time.Now().Unix()
	members := []routing.Member{{Client: "one", Ingress: "lan"}, {Client: "two", Ingress: "wg"}}
	dst := netip.MustParseAddr("198.51.100.10")
	var candidates []routing.Candidate
	home := routing.Fence{Scope: "home", Base: 1, Generation: 2, Epoch: 1}
	other := home
	other.Scope = "work"
	if split {
		home.Generation++
		other.Generation++
	}
	profile := func(f routing.Fence, ms []routing.Member, exit string) routing.Candidate {
		c := routing.Candidate{Fence: f, Members: ms, Default: routing.Target{Action: routing.Block}}
		web := routing.Rule{ID: "web", Source: "manual", Priority: 1, Domain: "lab.example", Protocol: "tcp", Direction: "out", Src: netip.MustParsePrefix("0.0.0.0/0"), Dst: netip.PrefixFrom(dst, 32), FirstPort: 18080, LastPort: 18080, Target: routing.Target{Action: routing.Route, Exit: exit}}
		c.Rules = append(c.Rules, web)
		for _, m := range ms {
			c.Answers = append(c.Answers, routing.Answer{Scope: f.Scope, Member: m, Generation: f.Generation, Producer: "dns", Name: "lab.example", Address: dst, Observed: now, Expires: now + 60})
		}
		if f == home {
			udp := web
			udp.ID = "voice"
			udp.Protocol = "udp"
			udp.Domain = ""
			udp.Target.Exit = "a"
			c.Rules = append(c.Rules, udp)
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
			for _, proto := range []string{"tcp", "udp"} {
				src := netip.MustParseAddr("10.1.0.2")
				if m.Ingress == "wg" {
					src = netip.MustParseAddr("10.2.0.2")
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
				entries = append(entries, linux.Entry{Ingress: "vg" + m.Ingress, Source: src, Destination: dst, Protocol: proto, Port: f.DstPort, Path: path})
			}
		}
	}
	w := netapi.Window{From: now, Until: now + 60}
	p, err := linux.Compile(sha256.Sum256(digests), home.Epoch, home.Generation, w, entries)
	if err != nil {
		t.Fatal(err)
	}
	a := netapi.Authority{Enabled: true, Peer: netapi.Owner, Supported: netapi.Linux | netapi.IPv4, OperationID: "packet-" + strconv.FormatUint(home.Generation, 10), CorrelationID: "session", Epoch: home.Epoch, Generation: home.Generation}
	e, err := linux.OpenLab(p, a)
	if err != nil {
		t.Fatal(err)
	}
	command := func(phase netapi.Phase) netapi.Command {
		q, err := p.Plan(phase).Command(a.OperationID, a.CorrelationID, time.Unix(w.Until, 0))
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	return e, command(netapi.Apply), command(netapi.Compensate)
}

const sendPacket = `
import socket, sys
with socket.socket(type=socket.SOCK_STREAM if sys.argv[1]=="tcp" else socket.SOCK_DGRAM) as sock:
    sock.settimeout(float(sys.argv[2]))
    try:
        sock.connect(("198.51.100.10",18080))
        sock.sendall(b"probe")
        print(sock.recv(32).decode())
    except TimeoutError:
        print("blocked")
`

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
	probe := func(pid, proto, want string) {
		t.Helper()
		timeout := "4"
		if want == "blocked" {
			timeout = "0.8"
		}
		out, err := exec.CommandContext(ctx, "/usr/bin/nsenter", "-t", pid, "-n", "/usr/bin/python3", "-I", "-c", sendPacket, proto, timeout).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("pid=%s %s want %s, got %q %v", pid, proto, want, out, err)
		}
	}
	route := func(verb string) {
		out, err := exec.CommandContext(ctx, "/usr/sbin/ip", "route", verb, "table", "102", "198.51.100.10/32", "via", "10.4.0.2").CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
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
	for _, split := range []bool{false, true} {
		e, apply, undo := labPolicy(t, split)
		for _, pid := range []string{lan, wg} {
			probe(pid, "tcp", "Aprobe")
			probe(pid, "udp", "Aprobe")
		}
		stale := apply
		stale.Epoch++
		if _, err := e.Execute(ctx, stale); err != netapi.ErrDenied {
			t.Fatal("stale epoch", err)
		}
		run(e, apply)
		run(e, apply)
		probe(lan, "tcp", "Bprobe")
		probe(lan, "udp", "Aprobe")
		if split {
			probe(wg, "tcp", "Aprobe")
			probe(wg, "udp", "blocked")
		} else {
			probe(wg, "tcp", "Bprobe")
			probe(wg, "udp", "Aprobe")
		}
		route("del")
		probe(lan, "tcp", "blocked")
		route("add")
		probe(lan, "tcp", "Bprobe")
		run(e, undo)
		probe(lan, "tcp", "Aprobe")
		probe(wg, "tcp", "Aprobe")
		probe(wg, "udp", "Aprobe")
		if _, err := e.Execute(ctx, apply); err != netapi.ErrConflict {
			t.Fatal("replayed after undo", err)
		}
	}
}
