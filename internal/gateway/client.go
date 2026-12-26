// Package gateway is a single-session outbound relay. It has no Core,
// executor or database dependencies. This pilot only accepts loopback.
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
)

// Credentials are supplied over a private pipe, never as command arguments.
type Credentials struct{ Controller, Certificate, Key string }

func connect(ctx context.Context, addr netip.AddrPort, creds Credentials) (net.Conn, time.Time, error) {
	if !addr.Addr().IsLoopback() || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return nil, time.Time{}, remote.ErrProtocol
	}
	block, rest := pem.Decode([]byte(creds.Controller))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, time.Time{}, remote.ErrProtocol
	}
	pin, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, time.Time{}, remote.ErrProtocol
	}
	pair, err := tls.X509KeyPair([]byte(creds.Certificate), []byte(creds.Key))
	if err != nil || pair.Leaf == nil || time.Now().Before(pair.Leaf.NotBefore) {
		return nil, time.Time{}, remote.ErrProtocol
	}
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	requested := false
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: addr.Addr().String(), NextProtos: []string{remote.ALPN},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != remote.ALPN || len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pin.Raw) {
				return remote.ErrProtocol
			}
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { requested = true; return &pair, nil },
	}
	dial := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 5 * time.Second}}
	conn, err := dial.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, time.Time{}, remote.ErrProtocol
	}
	until := pin.NotAfter
	if pair.Leaf.NotAfter.Before(until) {
		until = pair.Leaf.NotAfter
	}
	if !requested || !time.Now().Before(until) {
		conn.Close()
		return nil, time.Time{}, remote.ErrProtocol
	}
	return conn, until, nil
}

// Run requires an explicit controller acknowledgement before opening IPC.
// Neither pending requests nor cached permissions are carried across sessions.
func Run(ctx context.Context, addr netip.AddrPort, socket, scope string, creds Credentials) error {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return remote.ErrProtocol
	}
	link, until, err := connect(ctx, addr, creds)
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
	if err != nil || string(ack) != "READY/1\n" {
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
		if err = remote.Write(link, r); err != nil {
			return err
		}
		if r.Code == "closed" {
			return nil
		}
	}
}
