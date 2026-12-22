package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/remoteaudit"
	"vpnguard/internal/core/store"
)

func auditCert(t *testing.T, server bool) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func auditLoopback(t *testing.T, a store.AuditReceiver) (remoteaudit.Client, func()) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	host, peer := auditCert(t, true), auditCert(t, false)
	c := remoteaudit.Client{Address: ln.Addr().(*net.TCPAddr).AddrPort(), Installation: a.Installation,
		Identity: remoteaudit.Identity{Certificate: peer, Peer: host.Leaf}}
	s := remoteaudit.Server{Receiver: a, Identity: remoteaudit.Identity{Certificate: host, Peer: peer.Leaf}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	return c, stop
}

func auditBatch(t *testing.T, s *store.Store, n int) {
	t.Helper()
	ctx := t.Context()
	scope := fmt.Sprintf("audit-%d", n)
	p := op.Plan{Generation: 1, Epoch: 1, Previous: []byte("before"), Target: []byte("after"), Resources: []string{scope}}
	if err := s.InitScope(ctx, scope, p.Previous); err != nil {
		t.Fatal(err)
	}
	q := op.Request{Key: op.Key{Actor: "operator", Scope: scope, Token: "private-token"}, Candidate: p.Target, Deadline: time.Now().Add(time.Minute)}
	r, created, err := s.Admit(ctx, q, p)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if _, err := s.Advance(ctx, r.ID, op.Claim, op.Evidence{}); err != nil {
		t.Fatal(err)
	}
	fact := op.Evidence{ID: r.ID, Generation: 1, Epoch: 1, Digest: op.Digest(p.Target), Fenced: true, Verified: true, Recorded: time.Now(), Expires: q.Deadline}
	if _, err := s.Advance(ctx, r.ID, op.Resolve, fact); err != nil {
		t.Fatal(err)
	}
}

func auditFixture(t *testing.T) (*store.Store, store.AuditReceiver, store.AuditCheckpoint) {
	t.Helper()
	s, err := store.Create(t.Context(), filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	auditBatch(t, s, 0)
	a := store.AuditReceiver{Installation: "gateway-1", Directory: t.TempDir()}
	if err := os.Chmod(a.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	first, err := a.Enroll(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	return s, a, first
}

func TestRemoteAuditCatchupAndRollback(t *testing.T) {
	s, a, first := auditFixture(t)
	ctx := t.Context()
	dir := t.TempDir()
	old, fresh := filepath.Join(dir, "old.db"), filepath.Join(dir, "current.db")
	if _, err := s.Backup(ctx, old); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(a.Directory, "confirmed.v1")
	early, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	c, stop := auditLoopback(t, a)
	for i := 1; i <= 12; i++ {
		auditBatch(t, s, i)
	}
	want, err := s.NextAuditCheckpoint(ctx, first)
	if err != nil || want.Sequence-first.Sequence != 36 {
		t.Fatal(want, err)
	}
	links, _, err := s.AuditPage(ctx, first, want)
	if err != nil || len(links) >= 36 {
		t.Fatal(err)
	}
	if _, err := a.AcceptAuditPage(ctx, first, links[1:]); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("gap", err)
	}
	links[1].ID = "other"
	if _, err := a.AcceptAuditPage(ctx, first, links); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("unverified link", err)
	}
	if _, err := c.Publish(ctx, s, first); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Publish(ctx, s, first); !errors.Is(err, op.ErrConflict) {
		t.Fatal("replayed publication", err)
	}
	stop()
	if _, err := c.Publish(ctx, s, want); err == nil {
		t.Fatal("receiver unavailable")
	}
	if _, err := s.Backup(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if db, err := c.Open(ctx, fresh, want); err == nil || db != nil {
		t.Fatal("offline fallback")
	}
	// Simulate a lost reply. Independently validate the receiver's advanced
	// receipt against the host's older minimum after reconnecting.
	c, _ = auditLoopback(t, a)
	if got, err := c.Load(ctx, first); err != nil || got != want {
		t.Fatal(got, err)
	}
	if db, err := c.Open(ctx, old, first); db != nil || !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("old DB", err)
	}
	db, err := c.Open(ctx, fresh, first)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, early, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Load(ctx, want); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("receiver rollback", err)
	}
	if db, err := c.Open(ctx, old, want); db != nil || !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("both rolled back", err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Publish(ctx, s, first); err == nil {
		t.Fatal("implicit enrollment")
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestRemoteAuditMutualAuthentication(t *testing.T) {
	s, a, first := auditFixture(t)
	auditBatch(t, s, 1)
	c, _ := auditLoopback(t, a)
	for _, change := range []string{"client", "server", "installation", "missing-pin"} {
		bad := c
		switch change {
		case "client":
			bad.Identity.Certificate = auditCert(t, false)
		case "server":
			bad.Identity.Peer = auditCert(t, true).Leaf
		case "installation":
			bad.Installation = "another"
		case "missing-pin":
			bad.Identity.Peer = nil
		}
		if _, err := bad.Publish(t.Context(), s, first); err == nil {
			t.Fatal("untrusted request", change)
		}
		if got, err := a.Load(t.Context()); err != nil || got != first {
			t.Fatal(change, got, err)
		}
	}
	if got, err := c.Publish(t.Context(), s, first); err != nil || got.Sequence != first.Sequence+3 {
		t.Fatal(got, err)
	}
}
