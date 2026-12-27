package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/core/authn"
	"vpnguard/internal/core/management"
	"vpnguard/internal/core/pilot"
)

// Exercise the actual binary, including the offline sample, a local change,
// SIGKILL before the ACK, rejection of a prior-session ACK and replay.
func TestGatewaySpoolProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "gateway")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", bin, "./cmd/vpnguard-gateway")
	build.Dir = "../../.."
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	opts, p := lab(t)
	o, stop, done := startPilot(t, opts, p)
	defer stop()
	a, err := authn.New([]authn.Account{{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.Service, Name: "gateway", Profiles: map[string]authn.Role{opts.Scope: {Rights: pilot.ViewProfile}}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "ipc")
	local, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	deadline := time.Now().Add(25 * time.Second)
	local.SetDeadline(deadline)
	tcp.SetDeadline(deadline)
	serve := func() <-chan error {
		t.Helper()
		c, err := local.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		s, err := a.Bind(c, time.Minute)
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		f := sessionFleet(t, s.Access, o)
		finished := make(chan error, 1)
		go func() { finished <- management.Serve(ctx, c, f, opts.Scope) }()
		return finished
	}
	accept := func() *net.TCPConn {
		t.Helper()
		c, err := tcp.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(deadline)
		return c
	}
	client, server := auditCert(t, false), auditCert(t, true)
	roots := x509.NewCertPool()
	roots.AddCert(client.Leaf)
	key, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	input, err := json.Marshal(map[string]string{"Controller": encode("CERTIFICATE", server.Leaf.Raw), "Certificate": encode("CERTIFICATE", client.Leaf.Raw), "Key": encode("PRIVATE KEY", key)})
	if err != nil {
		t.Fatal(err)
	}
	start := func() *exec.Cmd {
		t.Helper()
		command := exec.CommandContext(ctx, bin, "--pilot-spool", socket, tcp.Addr().String(), opts.Scope, dir)
		command.Stdin = bytes.NewReader(input)
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if command.ProcessState == nil {
				command.Process.Kill()
				command.Wait()
			}
		})
		return command
	}
	proc := start()
	// Fail the first handshake. Only a fresh, read-only local sample may run.
	accept().Close()
	<-serve()
	if r := <-submit(t, o, fleetEdit(t, o, 0)); r.Err != nil {
		t.Fatal(r.Err)
	}
	var first remote.Delivery
	for round := range 3 {
		link := tls.Server(accept(), &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, NextProtos: []string{remote.TelemetryALPN}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots})
		defer link.Close()
		if _, err = link.Write([]byte("READY/2\n")); err != nil {
			t.Fatal(err)
		}
		closed := serve()
		reader := bufio.NewReaderSize(link, remote.MaxFrame)
		h, err := remote.Read[remote.Hello](reader)
		if err != nil || !h.Valid(opts.Scope) {
			t.Fatal("hello", err)
		}
		var seq uint64
		send := func(method string) remote.Delivery {
			t.Helper()
			seq++
			q := remote.Request{Session: h.Session, ID: "snapshot", Sequence: seq, Scope: h.Scope, Method: method, DeadlineMS: deadline.UnixMilli()}
			if err := remote.Write(link, q); err != nil {
				t.Fatal(err)
			}
			r, err := remote.Read[remote.Reply](reader)
			if err != nil || !r.Valid(q) {
				t.Fatal(r, err)
			}
			if method == "close" {
				return remote.Delivery{}
			}
			if r.Revision != 1 || !r.Ready {
				t.Fatal("missing local edit", r)
			}
			d, err := remote.Read[remote.Delivery](reader)
			if err != nil || d.Sequence != seq || d.Session != h.Session {
				t.Fatal("delivery", d, err)
			}
			return d
		}
		d := send("snapshot")
		if d.Sample.Number != 1 || d.Sample.Revision != 0 || !d.Stale || !d.Sample.Ready || !d.Sample.Transition || d.LostSamples+d.LostTransitions != 0 {
			t.Fatal("stale snapshot", d)
		}
		if round == 0 {
			first = d
			if err = proc.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if proc.Wait() == nil {
				t.Fatal("unexpected clean exit")
			}
			<-closed
			proc = start()
			continue
		}
		if d.Stream != first.Stream || d.Sample != first.Sample || d.Session == first.Session {
			t.Fatal("bad replay")
		}
		if round == 1 {
			if err = remote.Write(link, first.Receipt()); err != nil {
				t.Fatal(err)
			}
			<-closed
			<-serve() // Fresh local observation on disconnect.
			continue
		}
		if err = remote.Write(link, d.Receipt()); err != nil {
			t.Fatal(err)
		}
		newer := send("snapshot")
		if newer.Sample.Number != 2 || newer.Sample.Revision != 1 || newer.Stale || newer.Watermark != 2 {
			t.Fatal("missing change", newer)
		}
		if err = remote.Write(link, newer.Receipt()); err != nil {
			t.Fatal(err)
		}
		empty := send("snapshot")
		if empty.Sample.Number != 0 || empty.Watermark != 2 {
			t.Fatal("not drained", empty)
		}
		send("close")
		if err = <-closed; err != nil {
			t.Fatal(err)
		}
		if err = proc.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "telemetry.v1"))
	if err != nil || bytes.Contains(data, []byte("PRIVATE KEY")) || bytes.Contains(data, []byte("CERTIFICATE")) || bytes.Contains(data, []byte(first.Session)) || bytes.Contains(data, []byte(socket)) {
		t.Fatal("spool content", err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
