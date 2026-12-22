// Package remoteaudit sends bounded continuations of a previously enrolled
// journal to an independent host. Each connection carries only one request.
// The host supplies its own listener. No network service starts automatically.
package remoteaudit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/store"
)

const (
	protocol = "vpnguard-audit/1"
	maxFrame = 128 << 10
	timeout  = 5 * time.Second
)

// Identity binds exactly one local key and a pinned peer leaf to an
// installation. Both certificate validity and key usage are verified.
type Identity struct {
	Certificate tls.Certificate
	Peer        *x509.Certificate
}

func (id Identity) config(serverIP netip.Addr) (*tls.Config, error) {
	if len(id.Certificate.Certificate) == 0 || id.Certificate.PrivateKey == nil || id.Peer == nil ||
		len(id.Peer.Raw) == 0 || bytes.Equal(id.Certificate.Certificate[0], id.Peer.Raw) {
		return nil, op.ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(id.Peer)
	c := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{protocol}, SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != protocol || len(cs.VerifiedChains) == 0 || !cs.PeerCertificates[0].Equal(id.Peer) {
				return store.ErrIntegrity
			}
			return nil
		}}
	if serverIP.IsValid() {
		c.ServerName = serverIP.String()
		c.RootCAs = roots
		c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &id.Certificate, nil }
	} else {
		c.Certificates = []tls.Certificate{id.Certificate}
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = roots
	}
	return c, nil
}

type request struct {
	Installation string
	Previous     store.AuditCheckpoint
	Links        []store.AuditLink
}
type response struct {
	Code string
	Head store.AuditCheckpoint
}

func write(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil || len(b) > maxFrame {
		return op.ErrInvalid
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func read(r io.Reader, v any) error {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return err
	}
	if n == 0 || n > maxFrame {
		return op.ErrInvalid
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if json.Unmarshal(b, v) != nil {
		return op.ErrInvalid
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(canonical, b) {
		return op.ErrInvalid
	}
	return nil
}

func valid(c store.AuditCheckpoint) bool {
	if c.Sequence <= 0 || len(c.Digest) != 64 {
		return false
	}
	b, err := hex.DecodeString(c.Digest)
	return err == nil && hex.EncodeToString(b) == c.Digest
}

func unicast(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == ""
}

// Server handles a single configured installation. The zero address policy
// permits only loopback. Off-host service requires an exact local address,
// port and client IP supplied independently by trusted host configuration.
type Server struct {
	Identity Identity
	Receiver store.AuditReceiver
	Bind     netip.AddrPort
	ClientIP netip.Addr
	// Rejected receives only a fixed reason code. It must not block.
	Rejected func(string)
}

func (s Server) allowed(local netip.AddrPort) bool {
	if local.Port() == 0 {
		return false
	}
	if s.Bind == (netip.AddrPort{}) && s.ClientIP == (netip.Addr{}) {
		return local.Addr().IsLoopback()
	}
	return s.Bind == local && unicast(local.Addr()) && unicast(s.ClientIP)
}

// Serve owns a validated listener until shutdown. One bounded exchange at
// a time keeps receiver work and in-flight sensitive data bounded.
func (s Server) Serve(ctx context.Context, ln *net.TCPListener) error {
	if ln == nil || !s.allowed(ln.Addr().(*net.TCPAddr).AddrPort()) || s.Receiver.Installation == "" {
		return op.ErrInvalid
	}
	cfg, err := s.Identity.config(netip.Addr{})
	if err != nil {
		return err
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if code := s.handle(ctx, cfg, conn); code != "" && s.Rejected != nil {
			s.Rejected(code)
		}
	}
}

func (s Server) handle(parent context.Context, cfg *tls.Config, conn *net.TCPConn) string {
	defer conn.Close()
	ip := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
	if s.ClientIP.IsValid() && s.ClientIP != ip || !s.ClientIP.IsValid() && !ip.IsLoopback() {
		return "address"
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	stream := tls.Server(conn, cfg)
	if err := stream.HandshakeContext(ctx); err != nil {
		return "authentication"
	}
	var q request
	if err := read(stream, &q); err != nil || q.Installation != s.Receiver.Installation || !valid(q.Previous) {
		return "request"
	}
	var head store.AuditCheckpoint
	var err error
	if q.Links == nil {
		head, err = s.Receiver.Load(ctx)
		if err == nil && (head.Sequence < q.Previous.Sequence || head.Sequence == q.Previous.Sequence && head != q.Previous) {
			err = store.ErrIntegrity
		}
	} else {
		head, err = s.Receiver.AcceptAuditPage(ctx, q.Previous, q.Links)
	}
	answer := response{Head: head}
	switch {
	case errors.Is(err, op.ErrConflict):
		answer = response{Code: "conflict"}
	case errors.Is(err, store.ErrBusy):
		answer = response{Code: "busy"}
	case err != nil:
		answer = response{Code: "unconfirmed"}
	}
	if err := write(stream, answer); err != nil {
		return "response"
	}
	return answer.Code
}

// Client requires an exact, separately configured AllowRemote for nonlocal
// destinations. Numeric addresses bypass DNS and proxy configuration.
type Client struct {
	Identity             Identity
	Installation         string
	Address, AllowRemote netip.AddrPort
}

func (c Client) allowed() bool {
	if c.Address.Port() == 0 {
		return false
	}
	if c.AllowRemote == (netip.AddrPort{}) {
		return c.Address.Addr().IsLoopback()
	}
	return c.Address == c.AllowRemote && unicast(c.Address.Addr())
}

func (c Client) call(parent context.Context, previous store.AuditCheckpoint, links []store.AuditLink) (store.AuditCheckpoint, error) {
	var zero store.AuditCheckpoint
	if !c.allowed() || !valid(previous) || c.Installation == "" {
		return zero, op.ErrInvalid
	}
	cfg, err := c.Identity.config(c.Address.Addr())
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.Address.String())
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	stream := tls.Client(conn, cfg)
	if err := stream.HandshakeContext(ctx); err != nil {
		return zero, err
	}
	if err := write(stream, request{c.Installation, previous, links}); err != nil {
		return zero, err
	}
	var reply response
	if err := read(stream, &reply); err != nil {
		return zero, err
	}
	switch reply.Code {
	case "conflict":
		return zero, op.ErrConflict
	case "busy":
		return zero, store.ErrBusy
	case "":
		if valid(reply.Head) && (reply.Head == previous || reply.Head.Sequence > previous.Sequence) {
			return reply.Head, nil
		}
	}
	return zero, store.ErrIntegrity
}

// Load requires the host's independently retained floor. A newer receipt
// still needs verification against the local journal before serving clients.
func (c Client) Load(ctx context.Context, minimum store.AuditCheckpoint) (store.AuditCheckpoint, error) {
	return c.call(ctx, minimum, nil)
}

// Open verifies both commitments and checks that the receiver did not
// advance during the local open. An unavailable receiver never implies trust.
func (c Client) Open(ctx context.Context, path string, minimum store.AuditCheckpoint) (*store.Store, error) {
	head, err := c.Load(ctx, minimum)
	if err != nil {
		return nil, err
	}
	db, err := store.OpenAudited(ctx, path, head)
	if err != nil {
		return nil, err
	}
	if _, err = db.NextAuditCheckpoint(ctx, minimum); err == nil {
		var current store.AuditCheckpoint
		current, err = c.Load(ctx, head)
		if err == nil && current != head {
			err = op.ErrConflict
		}
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// Publish advances bounded pages to one validated head. On any failure,
// including a lost reply, reload the confirmed prefix before retrying.
func (c Client) Publish(ctx context.Context, db *store.Store, previous store.AuditCheckpoint) (store.AuditCheckpoint, error) {
	var zero store.AuditCheckpoint
	if db == nil || !valid(previous) {
		return zero, op.ErrInvalid
	}
	head, err := db.NextAuditCheckpoint(ctx, previous)
	if err != nil {
		return zero, err
	}
	if head == previous {
		got, err := c.Load(ctx, previous)
		if err != nil {
			return zero, err
		}
		if got != head {
			return zero, op.ErrConflict
		}
	}
	for previous != head {
		links, next, err := db.AuditPage(ctx, previous, head)
		if err != nil {
			return zero, err
		}
		got, err := c.call(ctx, previous, links)
		if err != nil {
			return zero, err
		}
		if got != next {
			return zero, store.ErrIntegrity
		}
		previous = next
	}
	return head, nil
}
