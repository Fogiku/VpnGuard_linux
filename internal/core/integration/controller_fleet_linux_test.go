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
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/store"
)

// The controller binary shares neither a database nor an address space
// with either gateway. Both local owners grant writes, only one target
// allows the operator to request them.
func TestControllerFleet(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	bin := t.TempDir()
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", bin+"/", "./cmd/vpnguard-gateway", "./cmd/vpnguard-controller")
	build.Dir = "../../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	ctx, abort := context.WithTimeout(ctx, 25*time.Second)
	defer abort()
	type target struct {
		ID, Address, Scope, Directory string
		AllowSetPool                  bool
	}
	type creds struct{ Gateway, Certificate, Key string }
	type change struct {
		Action      string
		Version     uint64
		Credentials *creds
	}
	type patch struct {
		ID, Ticket string
		DeadlineMS int64
		Edit       remote.Edit
	}
	type command struct {
		Target     string
		Enrollment *change
		Patch      *patch
	}
	type event struct {
		Target, Ticket string
		Outcome        *struct {
			ID, Code string
			Revision uint64
			Replay   bool
		}
		Report *struct {
			State string
			Live  *struct {
				Revision uint64
				Rights   remote.Capabilities
			}
		}
	}
	var targets []target
	var ports []net.Listener
	for i, name := range []string{"east", "west"} {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, l)
		targets = append(targets, target{name, l.Addr().String(), name, updateDir(t), i == 0})
	}
	cmd := exec.CommandContext(ctx, filepath.Join(bin, "vpnguard-controller"), "--pilot-fleet")
	in, err := cmd.StdinPipe()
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
			abort()
			cmd.Wait()
		}
	}()
	send := func(v any) {
		t.Helper()
		if err := json.NewEncoder(in).Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	dec := json.NewDecoder(out)
	read := func(name, state string) event {
		t.Helper()
		for {
			var e event
			if err := dec.Decode(&e); err != nil {
				t.Fatal(err, name, state)
			}
			if e.Target == name && ((e.Report != nil && e.Report.State == state) || (e.Outcome != nil && e.Outcome.Code == state)) {
				return e
			}
			if e.Report == nil || e.Report.State != "online" {
				t.Fatal("unexpected event", e.Target, e.Report, e.Outcome)
			}
		}
	}
	for _, l := range ports {
		l.Close()
	}
	send(targets)
	pemText := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	key := func(c tls.Certificate) string {
		b, e := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		if e != nil {
			t.Fatal(e)
		}
		return pemText("PRIVATE KEY", b)
	}
	views := map[string]event{}
	for _, node := range targets {
		client, server := auditCert(t, false), auditCert(t, true)
		srv, cli := pemText("CERTIFICATE", server.Leaf.Raw), pemText("CERTIFICATE", client.Leaf.Raw)
		send(command{node.ID, &change{"register", 1, &creds{cli, srv, key(server)}}, nil})
		read(node.ID, "listening")
		opts, _ := lab(t)
		opts.Scope = node.Scope
		if err := store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
			return db.InitScope(ctx, opts.Scope, profile.Normalized(opts.Scope, opts.Baseline))
		}); err != nil {
			t.Fatal(err)
		}
		p := simulator.Pool{Directory: updateDir(t)}
		if err := p.Init(ctx, opts.Scope, opts.Epoch, opts.Baseline); err != nil {
			t.Fatal(err)
		}
		o, stop, done := startPilot(t, opts, p)
		defer func() {
			stop()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()
		a, err := authn.New([]authn.Account{{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.Service, Name: "gateway", Profiles: map[string]authn.Role{opts.Scope: {Rights: pilot.ApplyPolicy | pilot.ViewProfile | pilot.ReadHistory}}}})
		if err != nil {
			t.Fatal(err)
		}
		socket := filepath.Join(t.TempDir(), "ipc")
		ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		defer ln.Close()
		deadline, _ := ctx.Deadline()
		ln.SetDeadline(deadline)
		raw, _ := json.Marshal(map[string]string{"Controller": srv, "Certificate": cli, "Key": key(client)})
		worker, kill := context.WithCancel(ctx)
		gw := exec.CommandContext(worker, filepath.Join(bin, "vpnguard-gateway"), "--pilot-spool", socket, node.Address, node.Scope, updateDir(t))
		gw.Stdin = bytes.NewReader(raw)
		if e = gw.Start(); e != nil {
			kill()
			t.Fatal(e)
		}
		defer func() { kill(); gw.Wait() }()
		c, e := ln.AcceptUnix()
		if e != nil {
			t.Fatal(e)
		}
		s, e := a.Bind(c, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		f := sessionFleet(t, s.Access, o)
		go management.Serve(ctx, c, f, node.Scope)
		views[node.ID] = read(node.ID, "online")
	}
	ticket := views["east"].Ticket
	if ticket == "" || views["west"].Ticket != "" || !views["west"].Report.Live.Rights.SetPool {
		t.Fatal("write permission crossed targets")
	}
	submitEdit := func(node, id, token string, base uint64, want string) event {
		t.Helper()
		send(command{node, nil, &patch{id, token, time.Now().Add(10 * time.Second).UnixMilli(), remote.Edit{Expected: base, Parallel: 5, TimeoutMS: 60}}})
		e := read(node, want)
		if e.Outcome.ID != id {
			t.Fatal("request mismatch")
		}
		return e
	}
	submitEdit("west", "update", ticket, 0, "rejected")
	send(command{"west", &change{"revoke", 2, nil}, nil})
	read("west", "revoked")
	first := submitEdit("east", "update", ticket, 0, "committed")
	if first.Outcome.Revision != 1 || first.Outcome.Replay {
		t.Fatal(first.Outcome)
	}
	next := read("east", "online")
	if next.Ticket == ticket || next.Report.Live.Revision != 1 {
		t.Fatal("receipt did not refresh")
	}
	submitEdit("east", "second", ticket, 1, "rejected")
	submitEdit("east", "third", next.Ticket, 0, "rejected")
	send(command{"east", &change{"revoke", 2, nil}, nil})
	read("east", "revoked")
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}
