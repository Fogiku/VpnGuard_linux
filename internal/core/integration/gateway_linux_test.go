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
	"vpnguard/internal/core/state"
)

func TestGatewayProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "gateway")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", bin, "./cmd/vpnguard-gateway")
	build.Dir = "../../.."
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	a, first, b, second := twoPools(t)
	x, y := member(t, a, first), member(t, b, second)
	stop, done := startFleet(t, x, y)
	role := authn.Role{Rights: pilot.ApplyPolicy | pilot.ViewProfile | pilot.ReadHistory}
	accounts := []authn.Account{{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.Service, Name: "gateway", Profiles: map[string]authn.Role{a.Scope: role}}}
	auth, err := authn.New(accounts)
	if err != nil {
		t.Fatal(err)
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
	var prior string
	var base uint64
	for _, mode := range []string{"wrong-pin", "no-client-auth", "commit", "retry", "revoked", "read-only"} {
		t.Log(mode)
		func() {
			listen, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listen.Close()
			limit := time.Now().Add(10 * time.Second)
			listen.SetDeadline(limit)
			socket := filepath.Join(t.TempDir(), "s")
			local, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			local.SetDeadline(limit)
			pin := server
			if mode == "wrong-pin" {
				pin = auditCert(t, true)
			}
			input, err := json.Marshal(map[string]string{"Controller": encode("CERTIFICATE", pin.Leaf.Raw), "Certificate": encode("CERTIFICATE", client.Leaf.Raw), "Key": encode("PRIVATE KEY", key)})
			if err != nil {
				t.Fatal(err)
			}
			cctx, abort := context.WithDeadline(ctx, limit)
			defer abort()
			cmd := exec.CommandContext(cctx, bin, "--pilot", socket, listen.Addr().String(), a.Scope)
			cmd.Stdin = bytes.NewReader(input)
			var log bytes.Buffer
			cmd.Stderr = &log
			cmd.Stdout = &log
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				err := cmd.Wait()
				if mode == "read-only" {
					if err != nil || log.Len() != 0 {
						t.Errorf("clean close: %v", err)
					}
					return
				}
				if cctx.Err() != nil || err == nil || log.String() != "gateway pilot session ended\n" {
					t.Errorf("unexpected termination or output %v", err)
				}
			}()
			tcp, err := listen.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			tcp.SetDeadline(limit)
			cfg := &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, NextProtos: []string{remote.ALPN}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
			if mode == "no-client-auth" {
				cfg.ClientAuth = tls.NoClientCert
			}
			link := tls.Server(tcp, cfg)
			defer link.Close()
			err = link.HandshakeContext(cctx)
			if mode == "wrong-pin" || mode == "no-client-auth" {
				if mode == "wrong-pin" && err == nil {
					t.Fatal("untrusted controller accepted")
				}
				if err == nil {
					link.Write([]byte("READY/1\n"))
					if _, err = link.Read(make([]byte, 1)); err == nil {
						t.Fatal("unauthenticated relay")
					}
				}
				local.SetDeadline(time.Now().Add(50 * time.Millisecond))
				if c, err := local.AcceptUnix(); err == nil {
					c.Close()
					t.Fatal("unauthenticated IPC")
				}
				return
			}
			if err != nil || len(link.ConnectionState().VerifiedChains) == 0 {
				t.Fatal("mutual TLS", err)
			}
			if _, err = link.Write([]byte("READY/1\n")); err != nil {
				t.Fatal(err)
			}
			conn, err := local.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			session, err := auth.Bind(conn, time.Minute)
			if err != nil {
				conn.Close()
				t.Fatal(err)
			}
			f := sessionFleet(t, session.Access, x, y)
			ended := make(chan error, 1)
			go func() { ended <- management.Serve(cctx, conn, f, a.Scope) }()
			defer func() { session.Close(); <-ended }()
			reader := bufio.NewReaderSize(link, remote.MaxFrame)
			h, err := remote.Read[remote.Hello](reader)
			if err != nil || !h.Valid(a.Scope) || prior == h.Session {
				t.Fatal("hello", err)
			}
			prior = h.Session
			q := remote.Request{Session: h.Session, Sequence: 1, ID: "s", Scope: a.Scope, Method: "snapshot", DeadlineMS: limit.UnixMilli()}
			send := func() (remote.Reply, error) {
				t.Helper()
				if err := remote.Write(link, q); err != nil {
					t.Fatal(err)
				}
				return remote.Read[remote.Reply](reader)
			}
			r, err := send()
			if err != nil || !r.Valid(q) || !r.Ready {
				t.Fatal("snapshot", r, err)
			}
			if mode == "commit" {
				base = r.Revision
			} else if r.Revision != base+1 {
				t.Fatal("reconnect snapshot", r)
			}
			q.Sequence++
			q.Method = "capabilities"
			r, err = send()
			allowed := mode != "read-only"
			if err != nil || !r.Valid(q) || r.Capabilities == nil || r.Capabilities.SetPool != allowed || r.Capabilities.History != allowed || r.Capabilities.QueueLimit != a.Queue {
				t.Fatal("capabilities", r, err)
			}
			q.Sequence++
			q.Method = "history"
			r, err = send()
			if err != nil || !r.Valid(q) {
				t.Fatal("history", r, err)
			}
			if !allowed {
				if r.Code != "denied" || r.History != nil {
					t.Fatal("history visible without grant", r)
				}
			} else {
				if r.Code != "history" || r.History.Watermark != r.Revision {
					t.Fatal("watermark", r)
				}
				if mode != "commit" {
					if len(r.History.Entries) != 1 || r.History.Entries[0].Number != 1 || r.History.Entries[0].Parallel != 5 || r.History.Entries[0].TimeoutMS != 60 {
						t.Fatal("wrong settings", r.History)
					}
				}
				q.Sequence++
				q.After = r.History.Watermark + 1
				r, err = send()
				if err != nil || !r.Valid(q) || r.Code != "conflict" {
					t.Fatal("cursor ahead", r, err)
				}
				q.After = 0
			}
			q.Sequence++
			q.Method = "set_pool"
			q.ID = "adjust"
			q.Change = &remote.Edit{Expected: base, Parallel: 5, TimeoutMS: 60}
			if mode == "revoked" || mode == "read-only" {
				q.Change.Expected = base + 1
				q.Change.Parallel = 7
				q.ID = "another"
				if mode == "revoked" {
					accounts[0].Profiles[a.Scope] = authn.Role{Rights: pilot.ViewProfile}
					if err = auth.Replace(accounts); err != nil {
						t.Fatal(err)
					}
					if _, err = send(); err == nil {
						t.Fatal("revoked session remained open")
					}
					return
				}
				if r, err = send(); err != nil || r.Code != "rejected" {
					t.Fatal("read-only change", r, err)
				}
				q.Sequence++
				q.Method, q.Change = "close", nil
				if r, err = send(); err != nil || r.Code != "closed" {
					t.Fatal("close", r, err)
				}
				return
			}
			r, err = send()
			if err != nil || !r.Valid(q) || r.Code != "committed" || r.Replay != (mode == "retry") || r.Revision != base+1 {
				t.Fatal("edit", r, err)
			}
			q.Sequence++
			q.Change.Parallel = 6
			if r, err = send(); err != nil || r.Code != "rejected" {
				t.Fatal("intent changed under same key", r, err)
			}
			if _, err = send(); err == nil {
				t.Fatal("sequence replay")
			}
		}()
	}
	d, _ := x.Status().Views.Get(state.Desired)
	other, _ := y.Status().Views.Get(state.Desired)
	if d.Version.Revision != base+1 || other.Version.Revision != base || !x.Status().Ready || !y.Status().Ready {
		t.Error("fleet changed after disconnection", d.Version, other.Version)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
