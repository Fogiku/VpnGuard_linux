// Package support exposes bounded reports and optional authenticated checks on dedicated sockets.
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
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const Path = "/v1/diagnostics/report"

var ErrConfig = errors.New("invalid or unavailable support configuration")

type Session struct {
	diagnosticBusy     bool
	diagnosticNext     time.Time
	direct             *directAccess
	window             time.Time
	attempts           map[netip.Addr]int
	total              int
	link               tailLink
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
	if s.https != nil {
		s.https.Close()
	}
	if s.sshListener != nil {
		s.sshListener.Close()
	}
	for c := range s.active {
		// Closing only the Go descriptor would leave the OpenSSH copy alive.
		if s.direct != nil && s.direct.login != nil {
			if tcp, ok := c.Conn.(*net.TCPConn); ok {
				tcp.CloseRead()
				tcp.CloseWrite()
			}
		}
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
	if !time.Now().Before(s.until) {
		return false
	}
	if s.direct != nil {
		return s.direct.valid()
	}
	return os.SameFile(s.permit, permission(s.dir)) && s.link.valid()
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
	return StartWithTransport(dir, ttl, report, audit, false)
}

func StartWithTransport(dir string, ttl time.Duration, report func(context.Context) ([]byte, error), audit func(string), tailscale bool) (*Session, error) {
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
	httpsValue := string(read("https.addr"))
	if tailscale {
		if !strings.HasPrefix(httpsValue, "tailscale:") {
			return nil, ErrTailConfig
		}
		s.link, e = currentLink()
		if e != nil {
			return nil, e
		}
	}
	addr, e := s.link.resolve(httpsValue, false)
	if e != nil {
		return nil, e
	}
	cert, e := tls.X509KeyPair(read("server.crt"), read("server.key"))
	if e != nil || cert.Leaf == nil || time.Now().Before(cert.Leaf.NotBefore) || !s.until.Before(cert.Leaf.NotAfter) {
		return nil, ErrConfig
	}
	// A certificate generated for a previous tailnet IP cannot authenticate
	// this address. An operator-provided DNS certificate uses its own name.
	if tailscale && len(cert.Leaf.DNSNames) == 0 && cert.Leaf.VerifyHostname(s.link.addr.String()) != nil {
		return nil, ErrTailCert
	}
	s.digest, e = hex.DecodeString(strings.TrimSpace(string(read("token.sha256"))))
	if e != nil || len(s.digest) != sha256.Size {
		return nil, ErrConfig
	}
	var cfg *ssh.ServerConfig
	var sshAddr string
	if _, e = root.Lstat("ssh.addr"); !os.IsNotExist(e) {
		sshAddr, e = s.link.resolve(string(read("ssh.addr")), true)
		if e != nil {
			return nil, ErrConfig
		}
		cfg, e = configureSSH(read("ssh_host_key"), read("operator.pub"))
		if e != nil {
			return nil, ErrConfig
		}
	}
	s.https, e = s.link.listen(addr)
	if e != nil {
		return nil, ErrListen
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if cfg != nil {
		s.sshListener, e = s.link.listen(sshAddr)
		if e != nil {
			s.cancel()
			s.https.Close()
			return nil, ErrListen
		}
	}
	if !s.link.valid() {
		s.Close()
		return nil, ErrTailnet
	}
	s.run(cfg, &cert)
	return s, nil
}

func (s *Session) run(cfg *ssh.ServerConfig, cert *tls.Certificate) {
	if cfg != nil {
		go s.serveSSH(cfg)
	} else if s.direct != nil && s.direct.login != nil {
		go s.serveLogin(s.direct.login)
	}
	if s.https != nil {
		server := &http.Server{Handler: http.HandlerFunc(s.serveHTTP), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
		server.SetKeepAlivesEnabled(false)
		var web net.Listener = limited{s.https, s}
		if cert != nil {
			conf := &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS13}
			if s.DirectMode() == "combined" {
				web = mixedWeb(web, conf)
			} else {
				web = tls.NewListener(web, conf)
			}
		}
		go func() { defer s.Close(); _ = server.Serve(web) }()
	}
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
		if s.Tailscale() && (!tailRange.Contains(conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()) || !s.link.valid()) {
			conn.Close()
			continue
		}
		s.mu.Lock()
		if s.closed || len(s.active) >= 16 || !s.admit(conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(), time.Now()) {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		if s.direct != nil && s.direct.route != nil {
			s.direct.route.tcp.Add(1)
		}
		c := &tracked{conn, s}
		s.active[c] = true
		s.mu.Unlock()
		return c, nil
	}
}

func (s *Session) snapshot() ([]byte, bool) {
	s.mu.Lock()
	if s.report == nil || s.closed || time.Now().Before(s.next) || !s.allowed() {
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
		if s.direct != nil && s.direct.route != nil {
			s.direct.route.requests.Add(1)
		}
		return b, true
	}
}
func (s *Session) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	sealed := s.DirectMode() == "sealed" || (s.DirectMode() == "combined" && r.TLS == nil)
	if s.DirectMode() == "probe" || (sealed && r.RequestURI == "/") {
		s.serveCheck(w, r)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.NotFound(w, r)
		return
	}
	if r.TLS == nil && r.RequestURI == sshUpgradePath && s.SSHUpgradeEnabled() {
		s.serveSSHUpgrade(w, r)
		return
	}
	if sealed && r.Method == "POST" && s.direct.access.Check != nil {
		if name, ok := strings.CutPrefix(r.RequestURI, commandPrefix); ok && name != "report" && slices.Contains(s.DiagnosticCommands(), name) {
			s.serveSealed(w, r, name)
			return
		}
	}
	if r.Method != "GET" || r.RequestURI != Path {
		http.NotFound(w, r)
		return
	}
	if sealed {
		s.serveSealed(w, r, "report")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest := sha256.Sum256([]byte(token))
	if !ok || len(token) != 64 || len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(digest[:], s.digest) != 1 {
		s.audit(s.webProtocol() + " denied")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	b, ok := s.snapshot()
	if !ok {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	s.audit(s.webProtocol() + " report")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (s *Session) SSHEnabled() bool { return s.sshListener != nil }
