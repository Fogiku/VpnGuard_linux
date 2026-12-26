package integration

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"vpnguard/internal/core/routing"
)

// Keep the same TCP and UDP sockets for both families through a policy
// replacement. Do not send traffic in the lab's offline teardown interval.
// Observe responses on the client so an exit change, reset or routing error
// cannot masquerade as an intentional timeout.
const liveSockets = `
import socket, sys
peers=[]
for family,addr in [(socket.AF_INET,"198.51.100.10"),(socket.AF_INET6,"2001:db8:100::10")]:
    for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        s=socket.socket(family,kind)
        s.settimeout(3)
        s.connect((addr,18080))
        peers.append(s)
print(*(s.getsockname()[1] for s in peers),flush=True)
for line in sys.stdin:
    result=[]
    for i,s in enumerate(peers):
        s.settimeout(0.7 if line.strip()[i]=="-" else 3)
        try:
            s.sendall(b"stay")
            body=s.recv(128)
            if not body.startswith((b"Astay@",b"Bstay@")):
                raise RuntimeError(body)
            result.append(body[:1].decode())
        except TimeoutError:
            result.append("-")
    print("".join(result),flush=True)
`

func holdSockets(t *testing.T, pid string) func(string) []routing.Sample {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 50*time.Second)
	cmd := exec.CommandContext(ctx, "/usr/bin/nsenter", "-t", pid, "-n", "/usr/bin/python3", "-I", "-u", "-c", liveSockets)
	input, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		defer cancel()
		if err := cmd.Wait(); err != nil && !t.Failed() {
			t.Error("socket peer", err)
		}
	})
	scan := bufio.NewScanner(output)
	var ports [4]uint16
	if !scan.Scan() {
		t.Fatal("missing peer ports")
	}
	if _, err := fmt.Sscan(scan.Text(), &ports[0], &ports[1], &ports[2], &ports[3]); err != nil {
		t.Fatal(err)
	}
	return func(want string) []routing.Sample {
		t.Helper()
		if _, err := fmt.Fprintln(input, want); err != nil {
			t.Fatal(err)
		}
		if !scan.Scan() || scan.Text() != want {
			t.Fatalf("established connections of %s: got %q want %q (read %v)", pid, scan.Text(), want, scan.Err())
		}
		if want != "BABA" {
			return nil
		}
		var samples []routing.Sample
		labels := scan.Text()
		for i, port := range ports {
			src, dst := "10.1.0.2", "198.51.100.10"
			if i >= 2 {
				src, dst = "fd00:1::2", "2001:db8:100::10"
			}
			proto := []string{"tcp", "udp"}[i%2]
			if pid != os.Getenv("VG_LAB_LAN") {
				return nil
			}
			f := routing.Flow{Member: routing.Member{Client: "one", Ingress: "lan"}, Direction: "out", Protocol: proto, Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), DstPort: 18080}
			now := time.Now().Unix()
			o := routing.ConnectionObservation{Connection: routing.Connection{ID: fmt.Sprintf("socket-%d", i), SrcPort: port, Flow: f}, Actual: routing.Route, Exit: strings.ToLower(labels[i : i+1]), Seen: now, Until: now + 30}
			samples = append(samples, routing.Sample{Serial: uint64(i + 1), Observation: o})
		}
		return samples
	}
}

// Feed the exits observed by the live client to the same policy that
// generated the nft selectors. Let its own timer expire the DNS evidence.
func watchLabTTL(t *testing.T, f routing.Frame, until int64) {
	t.Helper()
	ctx, cancel := context.WithDeadline(t.Context(), time.Unix(until+3, 0))
	defer cancel()
	input := make(chan routing.Frame, 1)
	input <- f
	reports := 0
	err := routing.Watch(ctx, f.Active.Fence, input, func(_ context.Context, b routing.ReviewBatch) error {
		if b.Reset {
			return nil
		}
		reports++
		if len(b.Changes) != 4 || reports == 1 && b.Next != until {
			return fmt.Errorf("unexpected lab report %+v", b)
		}
		for i, v := range b.Changes {
			if reports == 2 && i%2 == 0 {
				if v.Change != routing.Stop || v.Target.Reason != routing.PendingDNS {
					return fmt.Errorf("TCP lease still active %+v", v)
				}
			} else if v.Change != routing.Keep {
				return fmt.Errorf("unrelated revocation %+v", v)
			}
		}
		if reports == 2 {
			close(input)
		}
		return nil
	})
	if err != nil || reports != 2 {
		t.Fatal("watch", reports, err)
	}
}
