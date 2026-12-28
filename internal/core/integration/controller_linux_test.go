package integration

import (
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

// Two independent executables. Only the Unix peer obtains local rights.
// The controller is killed between polls while Core remains writable.
func TestAutonomousController(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	bin := t.TempDir()
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", bin+"/", "./cmd/vpnguard-gateway", "./cmd/vpnguard-controller")
	build.Dir = "../../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	opts, p := lab(t)
	o, stop, done := startPilot(t, opts, p)
	defer stop()
	a, err := authn.New([]authn.Account{{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.Service, Name: "gateway", Profiles: map[string]authn.Role{opts.Scope: {Rights: pilot.ViewProfile | pilot.ReadHistory}}}})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "ipc")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, end := context.WithTimeout(ctx, 25*time.Second)
	defer end()
	deadline, _ := ctx.Deadline()
	ln.SetDeadline(deadline)
	serve := func() <-chan error {
		t.Helper()
		c, e := ln.AcceptUnix()
		if e != nil {
			t.Fatal(e)
		}
		s, e := a.Bind(c, time.Minute)
		if e != nil {
			c.Close()
			t.Fatal(e)
		}
		f := sessionFleet(t, s.Access, o)
		ch := make(chan error, 1)
		go func() { ch <- management.Serve(ctx, c, f, opts.Scope) }()
		return ch
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tcp.Addr().String()
	defer tcp.Close()
	dir := updateDir(t)
	client, server := auditCert(t, false), auditCert(t, true)
	encode := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	key := func(c tls.Certificate) string {
		b, e := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		if e != nil {
			t.Fatal(e)
		}
		return encode("PRIVATE KEY", b)
	}
	srv, cli := encode("CERTIFICATE", server.Leaf.Raw), encode("CERTIFICATE", client.Leaf.Raw)
	input, _ := json.Marshal(map[string]string{"Controller": srv, "Certificate": cli, "Key": key(client)})
	gateway := exec.CommandContext(ctx, filepath.Join(bin, "vpnguard-gateway"), "--pilot-spool", socket, addr, opts.Scope, updateDir(t))
	gateway.Stdin = bytes.NewReader(input)
	if err = gateway.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { end(); gateway.Wait() }()
	tcp.Close() // force offline sampling, before the first registration
	<-serve()
	edit := func(rev int) {
		t.Helper()
		if r := <-submit(t, o, fleetEdit(t, o, rev)); r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	edit(0)
	type keys struct{ Gateway, Certificate, Key string }
	type change struct {
		Action      string
		Version     uint64
		Credentials *keys
	}
	type report struct {
		State    string
		Version  uint64
		Progress struct {
			Stream   string
			Received uint64
			Tail     []struct {
				Sample remote.Sample
				Stale  bool
			}
		}
		Live *struct {
			Ready    bool
			Revision uint64
			Rights   remote.Capabilities
			Latest   []remote.Revision
		}
	}
	args := []string{"--pilot", addr, opts.Scope, dir}
	binary := filepath.Join(bin, "vpnguard-controller")
	creds := &keys{cli, srv, key(server)}
	var stream string
	for i, action := range []string{"register", "resume"} {
		cmd := exec.CommandContext(ctx, binary, args...)
		in, e := cmd.StdinPipe()
		if e != nil {
			t.Fatal(e)
		}
		out, e := cmd.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		send := func(c change) {
			t.Helper()
			if err := json.NewEncoder(in).Encode(c); err != nil {
				t.Fatal(err)
			}
		}
		dec := json.NewDecoder(out)
		read := func(state string) report {
			t.Helper()
			var v report
			if err := dec.Decode(&v); err != nil || v.State != state {
				t.Fatal("expected", state, v.State, err)
			}
			return v
		}
		send(change{action, 1, creds})
		saved := read("listening")
		if saved.Progress.Received != uint64(i) || saved.Progress.Stream != stream || saved.Live != nil {
			t.Fatal("restart lost cursor or reused live rights")
		}
		closed := serve()
		v := read("online")
		n := uint64(i + 1)
		if v.Version != 1 || v.Live == nil || !v.Live.Ready || v.Live.Revision != n || !v.Live.Rights.History || v.Live.Rights.SetPool || len(v.Live.Latest) != i+1 || v.Live.Latest[i].Number != n {
			t.Fatal("current view", v.Live)
		}
		if v.Progress.Received != n || len(v.Progress.Tail) != i+1 || !v.Progress.Tail[i].Stale || v.Progress.Tail[i].Sample.Revision != n-1 || v.Progress.Stream == "" || i > 0 && v.Progress.Stream != stream {
			t.Fatal("incorrect offline history", v.Progress)
		}
		stream = v.Progress.Stream
		if i == 0 {
			if cmd.Process.Kill() != nil || cmd.Wait() == nil {
				t.Fatal("expected forced exit")
			}
			<-closed
			<-serve() // the gateway observes revision one while offline
			edit(1)
			continue
		}
		send(change{"revoke", 2, nil})
		if v := read("revoked"); v.Version != 2 || v.Live != nil || cmd.Wait() != nil {
			t.Fatal("revoke failed")
		}
		<-closed
	}
	retry := exec.CommandContext(ctx, binary, args...)
	raw, _ := json.Marshal(change{"resume", 1, creds})
	retry.Stdin = bytes.NewReader(append(raw, '\n'))
	if out, e := retry.CombinedOutput(); e == nil || ctx.Err() != nil || string(out) != "controller pilot stopped\n" {
		t.Fatal("revoked registration resumed or leaked private input")
	}
	edit(2)
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
