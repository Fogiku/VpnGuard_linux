// Package gateway is a single-session outbound relay. It has no Core,
// executor or database dependencies. Only the opt-in observer can use a private network.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/gateway/spool"
)

// Credentials are supplied over a private pipe, never as command arguments.
type Credentials struct{ Controller, Certificate, Key string }

type identity struct {
	source netip.Addr // set only for a managed, read-only observer
	pin    *x509.Certificate
	pair   tls.Certificate
	until  time.Time
}

// Validate both credentials before touching the spool or starting offline
// sampling. A supervisor must be restarted with fresh keys on expiration.
func prepare(addr netip.AddrPort, creds Credentials, now time.Time) (identity, error) {
	if !addr.Addr().IsLoopback() || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return identity{}, remote.ErrProtocol
	}
	return prepareIdentity(addr, creds, now)
}

func prepareIdentity(addr netip.AddrPort, creds Credentials, now time.Time) (identity, error) {
	block, rest := pem.Decode([]byte(creds.Controller))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return identity{}, remote.ErrProtocol
	}
	pin, err := x509.ParseCertificate(block.Bytes)
	if err != nil || pin.VerifyHostname(addr.Addr().String()) != nil || now.Before(pin.NotBefore) {
		return identity{}, remote.ErrProtocol
	}
	pair, err := tls.X509KeyPair([]byte(creds.Certificate), []byte(creds.Key))
	if err != nil || pair.Leaf == nil || now.Before(pair.Leaf.NotBefore) {
		return identity{}, remote.ErrProtocol
	}
	until := pin.NotAfter
	if pair.Leaf.NotAfter.Before(until) {
		until = pair.Leaf.NotAfter
	}
	if !now.Before(until) {
		return identity{}, remote.ErrProtocol
	}
	return identity{pin: pin, pair: pair, until: until}, nil
}

func connect(ctx context.Context, addr netip.AddrPort, id identity, protocol string) (net.Conn, error) {
	pin := id.pin
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	requested := false
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: addr.Addr().String(), NextProtos: []string{protocol},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != protocol || len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pin.Raw) {
				return remote.ErrProtocol
			}
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { requested = true; return &id.pair, nil },
	}
	dial := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 5 * time.Second}}
	if id.source.IsValid() {
		if protocol != remote.ObserverALPN || !remote.ObserverPair(addr, id.source) {
			return nil, remote.ErrProtocol
		}
		dial.NetDialer.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(id.source, 0))
	}
	conn, err := dial.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, remote.ErrProtocol
	}
	if !requested || !time.Now().Before(id.until) {
		conn.Close()
		return nil, remote.ErrProtocol
	}
	return conn, nil
}

// Run requires an explicit controller acknowledgement before opening IPC.
// Neither pending requests nor cached permissions are carried across sessions.
func Run(ctx context.Context, addr netip.AddrPort, socket, scope string, creds Credentials) error {
	id, err := prepare(addr, creds, time.Now())
	if err != nil {
		return err
	}
	return runSession(ctx, addr, socket, scope, id, nil)
}
func runSession(ctx context.Context, addr netip.AddrPort, socket, scope string, id identity, queue *spool.Queue) error {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return remote.ErrProtocol
	}
	protocol, ready := remote.ALPN, "READY/1\n"
	if queue != nil {
		protocol, ready = remote.TelemetryALPN, "READY/2\n"
	}
	if id.source.IsValid() {
		if queue == nil {
			return remote.ErrProtocol
		}
		protocol, ready = remote.ObserverALPN, remote.ObserverReady
	}
	until := id.until
	link, err := connect(ctx, addr, id, protocol)
	if err != nil {
		return err
	}
	defer link.Close()
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { link.Close() })
	defer stop()
	in := bufio.NewReaderSize(link, remote.MaxFrame)
	if err = link.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	ack, err := in.ReadSlice('\n')
	if err != nil || string(ack) != ready {
		return remote.ErrProtocol
	}
	dial := net.Dialer{Timeout: 5 * time.Second}
	local, err := dial.DialContext(ctx, "unix", socket)
	if err != nil {
		return remote.ErrProtocol
	}
	defer local.Close()
	end := context.AfterFunc(ctx, func() { local.Close() })
	defer end()
	out := bufio.NewReaderSize(local, remote.MaxFrame)
	if err = local.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	h, err := remote.Read[remote.Hello](out)
	if err != nil || !h.Valid(scope) {
		return remote.ErrProtocol
	}
	if err = remote.Write(link, h); err != nil {
		return err
	}
	for seq := uint64(1); ; seq++ {
		if err = link.SetDeadline(time.Now().Add(remote.Idle)); err != nil {
			return err
		}
		q, err := remote.Read[remote.Request](in)
		if err != nil || !q.Valid(h, seq, time.Now()) {
			return remote.ErrProtocol
		}
		// Restrict operations before IPC, even if the local service account
		// has stronger rights or the paired controller misbehaves.
		if id.source.IsValid() && !q.Observable() {
			return remote.ErrProtocol
		}
		deadline := time.UnixMilli(q.DeadlineMS)
		if deadline.After(until) || ctx.Err() != nil {
			return remote.ErrProtocol
		}
		if err = local.SetDeadline(deadline); err != nil {
			return err
		}
		if err = link.SetDeadline(deadline); err != nil {
			return err
		}
		if err = remote.Write(local, q); err != nil {
			return err
		}
		r, err := remote.Read[remote.Reply](out)
		if err != nil || !r.Valid(q) {
			return remote.ErrProtocol
		}
		if id.source.IsValid() && r.Capabilities != nil {
			r.Capabilities.History = false
			r.Capabilities.PageSize = 0
			r.Capabilities.SetPool = false
		}
		if queue != nil && r.Code == "committed" && !r.Replay {
			if err = queue.Record(time.Now(), r.Ready, r.Revision, r.Generation); err != nil {
				return err
			}
		}
		if err = remote.Write(link, r); err != nil {
			return err
		}
		if queue != nil && r.Code == "snapshot" {
			if err = deliver(queue, link, in, h.Session, r); err != nil {
				return err
			}
		}
		if r.Code == "closed" {
			return nil
		}
	}
}
