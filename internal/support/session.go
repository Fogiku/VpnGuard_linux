// Package support exposes one bounded, read-only snapshot on dedicated sockets.
// It never mounts the agent's HTTP mux or invokes a shell.
package support

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const Path = "/v1/diagnostics/report"

var ErrConfig = errors.New("invalid or unavailable support configuration")

type Session struct {
	ctx                context.Context
	cancel             context.CancelFunc
	mu                 sync.Mutex
	closed             bool
	active             map[*tracked]bool
	done               chan struct{}
	until              time.Time
	dir                string
	permit             os.FileInfo
	https, sshListener net.Listener
	digest             []byte
	report             func(context.Context) ([]byte, error)
	audit              func(string)
	next               time.Time
}

func (s *Session) End() time.Time        { return s.until }
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.cancel()
	s.https.Close()
	if s.sshListener != nil {
		s.sshListener.Close()
	}
	for c := range s.active {
		c.Conn.Close()
	}
	close(s.done)
}

func permission(dir string) os.FileInfo {
	d, e := os.Lstat(dir)
	if e != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return nil
	}
	f, e := os.Lstat(filepath.Join(dir, "allow"))
	if e != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 {
		return nil
	}
	return f
}
func (s *Session) allowed() bool {
	return time.Now().Before(s.until) && os.SameFile(s.permit, permission(s.dir))
}

func endpoint(v string, private bool) (string, error) {
	addr, e := netip.ParseAddrPort(strings.TrimSpace(v))
	ip := addr.Addr()
	if e != nil || addr.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || !(ip.IsLoopback() || ip.IsGlobalUnicast()) || private && !(ip.IsPrivate() || ip.IsLoopback()) {
		return "", ErrConfig
	}
	return addr.String(), nil
}

// Start opens all requested sockets or none. There is no auto-resume.
func Start(dir string, ttl time.Duration, report func(context.Context) ([]byte, error), audit func(string)) (*Session, error) {
	if !filepath.IsAbs(dir) || ttl <= 0 || ttl > time.Hour || report == nil || audit == nil {
		return nil, ErrConfig
	}
	s := &Session{dir: dir, permit: permission(dir), until: time.Now().Add(ttl), done: make(chan struct{}), active: make(map[*tracked]bool), report: report, audit: audit}
	if s.permit == nil {
		return nil, ErrConfig
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, ErrConfig
	}
	defer root.Close()
	read := func(name string) []byte {
		st, e := root.Lstat(name)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 65536 {
			return nil
		}
		b, err := root.ReadFile(name)
		if err != nil {
			return nil
		}
		return b
	}
	addr, e := endpoint(string(read("https.addr")), false)
	if e != nil {
		return nil, ErrConfig
	}
	cert, e := tls.X509KeyPair(read("server.crt"), read("server.key"))
	if e != nil || cert.Leaf == nil || time.Now().Before(cert.Leaf.NotBefore) || !s.until.Before(cert.Leaf.NotAfter) {
		return nil, ErrConfig
	}
	s.digest, e = hex.DecodeString(strings.TrimSpace(string(read("token.sha256"))))
	if e != nil || len(s.digest) != sha256.Size {
		return nil, ErrConfig
	}
	var cfg *ssh.ServerConfig
	var sshAddr string
	if _, e = root.Lstat("ssh.addr"); !os.IsNotExist(e) {
		sshAddr, e = endpoint(string(read("ssh.addr")), true)
		if e != nil {
			return nil, ErrConfig
		}
		cfg, e = configureSSH(read("ssh_host_key"), read("operator.pub"))
		if e != nil {
			return nil, ErrConfig
		}
	}
	s.https, e = net.Listen("tcp", addr)
	if e != nil {
		return nil, ErrConfig
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if cfg != nil {
		s.sshListener, e = net.Listen("tcp", sshAddr)
		if e != nil {
			s.cancel()
			s.https.Close()
			return nil, ErrConfig
		}
		go s.serveSSH(cfg)
	}
	server := &http.Server{Handler: http.HandlerFunc(s.serveHTTP), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	server.SetKeepAlivesEnabled(false)
	secure := tls.NewListener(limited{s.https, s}, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	go func() { defer s.Close(); _ = server.Serve(secure) }()
	go func() {
		timer := time.NewTimer(time.Until(s.until))
		defer timer.Stop()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-timer.C:
				s.Close()
				return
			case <-tick.C:
				if !s.allowed() {
					s.Close()
					return
				}
			}
		}
	}()
	return s, nil
}

type limited struct {
	net.Listener
	s *Session
}
type tracked struct {
	net.Conn
	s *Session
}

func (c *tracked) Close() error {
	err := c.Conn.Close()
	c.s.mu.Lock()
	delete(c.s.active, c)
	c.s.mu.Unlock()
	return err
}
func (l limited) Accept() (net.Conn, error) {
	for {
		conn, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		s := l.s
		s.mu.Lock()
		if s.closed || len(s.active) >= 16 {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		c := &tracked{conn, s}
		s.active[c] = true
		s.mu.Unlock()
		return c, nil
	}
}

func (s *Session) snapshot() ([]byte, bool) {
	s.mu.Lock()
	if s.closed || time.Now().Before(s.next) || !s.allowed() {
		s.mu.Unlock()
		return nil, false
	}
	s.next = time.Now().Add(time.Second)
	s.mu.Unlock()
	b, e := s.report(s.ctx)
	if e != nil || len(b) > 1<<20 || !s.allowed() {
		return nil, false
	}
	select {
	case <-s.done:
		return nil, false
	default:
		return b, true
	}
}
func (s *Session) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != "GET" || r.RequestURI != Path || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.NotFound(w, r)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest := sha256.Sum256([]byte(token))
	if !ok || len(token) != 64 || len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(digest[:], s.digest) != 1 {
		s.audit("HTTPS denied")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	b, ok := s.snapshot()
	if !ok {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	s.audit("HTTPS report")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (s *Session) SSHEnabled() bool { return s.sshListener != nil }
