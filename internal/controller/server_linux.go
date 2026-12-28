package controller

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/linkstate"
)

type Credentials struct{ Gateway, Certificate, Key string }
type Change struct {
	Action      string
	Version     uint64
	Credentials *Credentials
}

// The private output is for the local supervisor. The last confirmed
// delivery and a live snapshot have intentionally different fields.
type Report struct {
	Version  uint64
	State    string
	Progress *Progress `json:",omitempty"`
	Live     *Live     `json:",omitempty"`
}
type Live struct {
	AtMS                 int64
	Revision, Generation uint64
	Ready                bool
	Rights               remote.Capabilities
	Latest               []remote.Revision `json:",omitempty"`
}
type identity struct {
	gateway netip.Addr
	config  *tls.Config
	until   time.Time
	pins    linkstate.Pins
}

func prepare(addr netip.AddrPort, credentials Credentials) (identity, error) {
	return preparePeer(addr, credentials, netip.Addr{})
}

func preparePeer(addr netip.AddrPort, credentials Credentials, gateway netip.Addr) (identity, error) {
	protocol := remote.TelemetryALPN
	if gateway.IsValid() {
		protocol = remote.ObserverALPN
	}
	block, tail := pem.Decode([]byte(credentials.Gateway))
	if block == nil || block.Type != "CERTIFICATE" || len(tail) != 0 {
		return identity{}, remote.ErrProtocol
	}
	peer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return identity{}, remote.ErrProtocol
	}
	pair, err := tls.X509KeyPair([]byte(credentials.Certificate), []byte(credentials.Key))
	if err != nil || pair.Leaf == nil {
		return identity{}, remote.ErrProtocol
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	if _, err = peer.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return identity{}, remote.ErrProtocol
	}
	servers := x509.NewCertPool()
	servers.AddCert(pair.Leaf)
	if _, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: servers, DNSName: addr.Addr().String()}); err != nil {
		return identity{}, remote.ErrProtocol
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{protocol}, Certificates: []tls.Certificate{pair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != protocol || len(cs.PeerCertificates) == 0 || !peer.Equal(cs.PeerCertificates[0]) {
				return remote.ErrProtocol
			}
			return nil
		},
	}
	until := peer.NotAfter
	if pair.Leaf.NotAfter.Before(until) {
		until = pair.Leaf.NotAfter
	}
	pins := linkstate.Pins{
		Client: sha256.Sum256(peer.Raw), Controller: sha256.Sum256(pair.Leaf.Raw),
		ClientKey:     sha256.Sum256(peer.RawSubjectPublicKeyInfo),
		ControllerKey: sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo),
	}
	return identity{gateway: gateway, config: cfg, until: until, pins: pins}, nil
}

type session struct {
	conn  net.Conn
	in    *bufio.Reader
	hello remote.Hello
	seq   uint64
	until time.Time
}

func (s *session) ask(method string, after uint64) (remote.Reply, error) {
	return s.exchange(method, method, after, nil, 0)
}
func (s *session) exchange(method, id string, after uint64, edit *remote.Edit, limit int64) (remote.Reply, error) {
	s.seq++
	deadline := time.Now().Add(5 * time.Second)
	if deadline.After(s.until) {
		deadline = s.until
	}
	if limit > 0 && limit < deadline.UnixMilli() {
		deadline = time.UnixMilli(limit)
	}
	q := remote.Request{Session: s.hello.Session, Scope: s.hello.Scope, ID: id, Method: method, After: after, Sequence: s.seq, DeadlineMS: deadline.UnixMilli(), Change: edit}
	if !q.Valid(s.hello, s.seq, time.Now()) {
		return remote.Reply{}, remote.ErrProtocol
	}
	if s.conn.SetDeadline(deadline) != nil || remote.Write(s.conn, q) != nil {
		return remote.Reply{}, remote.ErrProtocol
	}
	r, err := remote.Read[remote.Reply](s.in)
	if err != nil || !r.Valid(q) {
		return remote.Reply{}, remote.ErrProtocol
	}
	return r, nil
}
func (s *session) receive(b *inbox) (remote.Reply, bool, error) {
	r, err := s.ask("snapshot", 0)
	if err != nil {
		return r, false, err
	}
	d, err := remote.Read[remote.Delivery](s.in)
	if err != nil || d.Session != s.hello.Session || d.Sequence != s.seq {
		return r, false, remote.ErrProtocol
	}
	if err = b.accept(d, r, time.Now()); err != nil {
		return r, false, err
	}
	if d.Sample.Number == 0 {
		return r, false, nil
	}
	return r, true, remote.Write(s.conn, d.Receipt())
}

func monitor(ctx context.Context, c net.Conn, id identity, scope string, b *inbox, publish func(*Live, *offer), writable bool) error {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	link := tls.Server(c, id.config)
	if c.SetDeadline(time.Now().Add(5*time.Second)) != nil || link.HandshakeContext(ctx) != nil {
		return remote.ErrProtocol
	}
	ready := "READY/2\n"
	if id.gateway.IsValid() {
		ready = remote.ObserverReady
	}
	if _, err := io.WriteString(link, ready); err != nil {
		return err
	}
	in := bufio.NewReaderSize(link, remote.MaxFrame)
	h, err := remote.Read[remote.Hello](in)
	if err != nil || !h.Valid(scope) {
		return remote.ErrProtocol
	}
	s := session{conn: link, in: in, hello: h, until: id.until}
	for {
		// Bound even a dishonest sender's backlog between rights refreshes.
		for range 64 {
			_, more, e := s.receive(b)
			if e != nil {
				return e
			}
			if !more {
				break
			}
		}
		r, e := s.ask("capabilities", 0)
		if e != nil {
			return e
		}
		if id.gateway.IsValid() && (r.Capabilities.History || r.Capabilities.SetPool) {
			return remote.ErrProtocol
		}
		view := &Live{AtMS: time.Now().UnixMilli(), Revision: r.Revision, Generation: r.Generation, Ready: r.Ready, Rights: *r.Capabilities}
		if view.Rights.History && r.Revision > 0 && r.Revision <= remote.MaxRevision {
			page, e := s.ask("history", r.Revision-min(r.Revision, remote.PageSize))
			if e != nil {
				return e
			}
			if page.History != nil && page.History.Watermark == r.Revision {
				view.Latest = page.History.Entries
			}
			if page.Code == "denied" {
				view.Rights.History = false
				view.Rights.PageSize = 0
			}
		}
		var ch chan Patch
		var window *offer
		if writable && view.Rights.SetPool && view.Ready {
			ch = make(chan Patch, 1)
			window = &offer{ticket: rand.Text(), input: ch, result: make(chan Outcome, 1)}
		}
		publish(view, window)
		select {
		case <-time.After(4 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		case op := <-ch:
			// Only the dispatcher can fill this one-use mailbox. It is never
			// inherited by the next poll, identity, or connection.
			if op.Edit.Expected != view.Revision || op.DeadlineMS <= time.Now().UnixMilli() {
				window.result <- Outcome{ID: op.ID, Code: "rejected"}
				continue
			}
			reply, err := s.exchange("set_pool", op.ID, 0, &op.Edit, op.DeadlineMS)
			if err != nil {
				window.result <- Outcome{ID: op.ID, Code: "unknown"}
				return err
			}
			window.result <- Outcome{ID: op.ID, Code: reply.Code, Revision: reply.Revision, Replay: reply.Replay}
		}
	}
}

// serve owns one listener and handles one pinned gateway at a time.
// The master serializes local commands and publishes only completed polls.
func serve(ctx context.Context, ln net.Listener, id identity, scope string, b *inbox, version uint64, writable bool, notify func(Report, *offer)) error {
	defer ln.Close()
	ctx, cancel := context.WithDeadline(ctx, id.until)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	online := false
	publish := func(l *Live, window *offer) {
		// A stray or unauthenticated connection must not generate a
		// disconnect event or flood the trusted output pipe.
		if l == nil && !online {
			return
		}
		online = l != nil
		p := b.state.Data
		state := "online"
		if l == nil {
			state = "offline"
		}
		notify(Report{version, state, &p, l}, window)
	}
	for ctx.Err() == nil {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		if id.gateway.IsValid() {
			peer, ok := c.RemoteAddr().(*net.TCPAddr)
			if !ok || peer.AddrPort().Addr().Unmap() != id.gateway {
				c.Close()
				continue
			}
		}
		err = monitor(ctx, c, id, scope, b, publish, writable)
		c.Close()
		if errors.Is(err, linkstate.ErrState) {
			return err
		}
		publish(nil, nil)
	}
	return ctx.Err()
}
func readChanges(ctx context.Context, r io.Reader, ch chan<- Change) {
	defer close(ch)
	in := bufio.NewReaderSize(r, 64<<10)
	for {
		raw, err := in.ReadSlice('\n')
		if err != nil {
			clear(raw)
			return
		}
		var v Change
		err = json.Unmarshal(raw, &v)
		enc, _ := json.Marshal(v)
		valid := err == nil && bytes.Equal(enc, raw[:len(raw)-1])
		clear(enc)
		clear(raw)
		if !valid {
			return
		}
		select {
		case ch <- v:
		case <-ctx.Done():
			return
		}
	}
}

// Manage is driven exclusively over a trusted private pipe. A remote
// connection cannot enroll itself or re-enable a revoked identity.
func Manage(ctx context.Context, addr netip.AddrPort, scope, dir string, control io.ReadCloser, output io.Writer) error {
	return manage(ctx, addr, netip.Addr{}, scope, dir, control, output)
}

// Observe requires explicit endpoints and a distinct enrollment directory.
// The launcher must authorize this mode on both ends of the connection.
func Observe(ctx context.Context, addr netip.AddrPort, gateway netip.Addr, scope, dir string, control io.ReadCloser, output io.Writer) error {
	if !remote.ObserverPair(addr, gateway) {
		control.Close()
		return remote.ErrProtocol
	}
	return manage(ctx, addr, gateway, scope, dir, control, output)
}

func manage(ctx context.Context, addr netip.AddrPort, gateway netip.Addr, scope, dir string, control io.ReadCloser, output io.Writer) error {
	defer control.Close()
	if (!gateway.IsValid() && !addr.Addr().IsLoopback()) || addr.Addr().Zone() != "" || addr.Port() == 0 || !remote.ValidScope(scope) {
		return remote.ErrProtocol
	}
	parts := []string{"controller-v1", addr.String(), scope}
	if gateway.IsValid() {
		parts = append(parts, remote.ObserverALPN, gateway.String())
	}
	binding, _ := json.Marshal(parts)
	reg, err := linkstate.OpenRegistry(dir, sha256.Sum256(binding))
	if err != nil {
		return err
	}
	defer reg.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	changes := make(chan Change)
	go readChanges(ctx, control, changes)
	out := json.NewEncoder(output)
	events := make(chan Report)
	var done chan error
	var stop context.CancelFunc
	join := func() {
		if done != nil {
			stop()
			<-done
			done = nil
		}
	}
	defer join()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			stop()
			done = nil
			return err
		case report := <-events:
			if err := out.Encode(report); err != nil {
				return err
			}
		case change, ok := <-changes:
			join()
			if !ok || ((change.Action == "revoke") != (change.Credentials == nil)) {
				return remote.ErrProtocol
			}
			var id identity
			if change.Credentials != nil {
				id, err = preparePeer(addr, *change.Credentials, gateway)
				if err != nil {
					return err
				}
			}
			slot, e := reg.ApplyPrepared(change.Action, change.Version, id.pins, initialize)
			if e != nil {
				return e
			}
			if slot == nil {
				return out.Encode(Report{Version: change.Version, State: "revoked"})
			}
			b, e := openInbox(slot)
			if e != nil {
				slot.Close()
				return e
			}
			ln, e := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
			if e != nil {
				slot.Close()
				return e
			}
			p := b.state.Data
			if e = out.Encode(Report{Version: change.Version, State: "listening", Progress: &p}); e != nil {
				ln.Close()
				slot.Close()
				return e
			}
			worker, finish := context.WithCancel(ctx)
			stop = finish
			done = make(chan error, 1)
			go func(result chan<- error, version uint64) {
				e := serve(worker, ln, id, scope, b, version, false, func(r Report, _ *offer) {
					select {
					case events <- r:
					case <-worker.Done():
					}
				})
				slot.Close()
				result <- e
			}(done, change.Version)
		}
	}
}
