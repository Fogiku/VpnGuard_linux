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

func TestGatewayRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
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
	dir := updateDir(t)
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
	deadline := time.Now().Add(20 * time.Second)
	local.SetDeadline(deadline)
	tcp.SetDeadline(deadline)
	child, abort := context.WithDeadline(ctx, deadline)
	defer abort()
	args := []string{"--pilot-managed", socket, tcp.Addr().String(), opts.Scope, dir}
	cmd := exec.CommandContext(child, bin, args...)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	cmd.Stderr = &log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			abort()
			cmd.Wait()
		}
	}()
	decoder := json.NewDecoder(output)
	type keys struct{ Controller, Certificate, Key string }
	type change struct {
		Action      string
		Version     int
		Credentials *keys
	}
	apply := func(event change, state string) {
		t.Helper()
		if err := json.NewEncoder(input).Encode(event); err != nil {
			t.Fatal(err)
		}
		var receipt struct {
			Version int
			State   string
		}
		if err := decoder.Decode(&receipt); err != nil || receipt.Version != event.Version || receipt.State != state {
			t.Fatal(receipt, err)
		}
	}
	encode := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	var previous *tls.Conn
	var finished chan error
	disconnect := func() {
		t.Helper()
		if previous == nil {
			return
		}
		previous.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := previous.Read(make([]byte, 1)); err == nil {
			t.Fatal("old session active")
		} else if n, ok := err.(net.Error); ok && n.Timeout() {
			t.Fatal("old session did not close")
		}
		previous.Close()
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("local session not closed")
		}
	}
	var resume change
	for i, action := range []string{"register", "rotate"} {
		client, server := auditCert(t, false), auditCert(t, true)
		secret, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		resume = change{action, i + 1, &keys{encode("CERTIFICATE", server.Leaf.Raw), encode("CERTIFICATE", client.Leaf.Raw), encode("PRIVATE KEY", secret)}}
		apply(resume, "registered")
		disconnect()
		raw, err := tcp.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		raw.SetDeadline(deadline)
		roots := x509.NewCertPool()
		roots.AddCert(client.Leaf)
		link := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, NextProtos: []string{remote.TelemetryALPN}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots})
		if _, err = link.Write([]byte("READY/2\n")); err != nil {
			t.Fatal(err)
		}
		conn, err := local.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		s, err := a.Bind(conn, time.Minute)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		f := sessionFleet(t, s.Access, o)
		finished = make(chan error, 1)
		go func(out chan error) { out <- management.Serve(ctx, conn, f, opts.Scope) }(finished)
		reader := bufio.NewReaderSize(link, remote.MaxFrame)
		h, err := remote.Read[remote.Hello](reader)
		if err != nil || !h.Valid(opts.Scope) {
			t.Fatal(err)
		}
		q := remote.Request{Session: h.Session, Sequence: 1, ID: "fresh", Scope: h.Scope, Method: "snapshot", DeadlineMS: deadline.UnixMilli()}
		if err = remote.Write(link, q); err != nil {
			t.Fatal(err)
		}
		r, err := remote.Read[remote.Reply](reader)
		if err != nil || !r.Valid(q) || !r.Ready {
			t.Fatal(r, err)
		}
		d, err := remote.Read[remote.Delivery](reader)
		if err != nil || d.Watermark != 0 {
			t.Fatal(d, err)
		}
		previous = link
	}
	apply(change{"revoke", 3, nil}, "revoked")
	disconnect()
	if err = cmd.Wait(); err != nil || log.Len() != 0 {
		t.Fatal("unexpected exit or output", err)
	}
	resume.Action = "resume"
	data, _ := json.Marshal(resume)
	retry := exec.CommandContext(child, bin, args...)
	retry.Stdin = bytes.NewReader(append(data, '\n'))
	if output, err := retry.CombinedOutput(); err == nil || child.Err() != nil || string(output) != "gateway pilot session ended\n" {
		t.Fatal("revoked credentials accepted or unexpected output")
	}
	if r := <-submit(t, o, fleetEdit(t, o, 0)); r.Err != nil {
		t.Fatal("local edit after revocation", r.Err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
