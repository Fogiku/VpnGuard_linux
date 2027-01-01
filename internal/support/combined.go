package support

import (
	"bufio"
	"crypto/tls"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The owner explicitly delegates temporary logins to the panel. No endpoint
// in this package creates the permit or edits ~/.ssh/authorized_keys.
func loginPermit(name string) os.FileInfo {
	u, err := user.Lookup(name)
	if err != nil || !validLogin(name) || !filepath.IsAbs(u.HomeDir) || u.HomeDir == "/" {
		return nil
	}
	p := filepath.Join(u.HomeDir, ".ssh", "vpnguard-allow-session")
	for _, path := range []string{u.HomeDir, filepath.Dir(p), p} {
		f, err := os.Lstat(path)
		if err != nil || f.Mode().Perm()&0022 != 0 {
			return nil
		}
		owner, ok := f.Sys().(*syscall.Stat_t)
		if !ok || strconv.FormatUint(uint64(owner.Uid), 10) != u.Uid {
			return nil
		}
		if path == p {
			if f.Mode().IsRegular() && f.Size() == 0 && f.Mode().Perm() == 0600 {
				return f
			}
			return nil
		}
		if !f.IsDir() {
			return nil
		}
	}
	return nil
}

func (a *systemLogin) permitted() bool {
	if a.ownerUID != "" {
		u, err := user.Lookup(a.login)
		return err == nil && u.Username == a.login && u.Uid == a.ownerUID && u.Uid != "0" && u.Gid != "0"
	}
	return a.permit == nil || os.SameFile(a.permit, loginPermit(a.login))
}

// Accept connections before peeking. An idle peer cannot hold up other
// handshakes. Only a real tls.Conn can reach the bearer handler.
type mixedListener struct {
	net.Listener
	ready chan net.Conn
	done  chan struct{}
}

type prefixedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (l *mixedListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func mixedWeb(base net.Listener, conf *tls.Config) net.Listener {
	l := &mixedListener{base, make(chan net.Conn), make(chan struct{})}
	go func() {
		defer close(l.done)
		for {
			conn, err := base.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
				r := bufio.NewReaderSize(c, 512)
				b, e := r.Peek(1)
				if e != nil {
					c.Close()
					return
				}
				_ = c.SetReadDeadline(time.Time{})
				c = &prefixedConn{c, r}
				switch b[0] {
				case 0x16:
					c = tls.Server(c, conf)
				case 'G', 'H', 'P':
				default:
					c.Close()
					return
				}
				select {
				case l.ready <- c:
				case <-l.done:
					c.Close()
				}
			}(conn)
		}
	}()
	return l
}

func (a *systemLogin) matchesKeys(effective string) bool {
	if a.keys == "" {
		return true
	}
	for _, line := range strings.Split(effective, "\n") {
		if strings.HasPrefix(line, "authorizedkeysfile ") {
			return line == "authorizedkeysfile "+a.keys
		}
	}
	return false
}
