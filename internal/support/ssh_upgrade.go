package support

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const sshUpgradePath = "/v1/terminal/ssh"
const sshProtocol = "SSH/2.0"

func (s *Session) SSHUpgradeEnabled() bool {
	return s.DirectMode() == "combined" && s.direct.sshUpgrade && s.direct.sealed != nil && s.direct.login != nil && s.direct.login.keys != ""
}

// Only the combined temporary login can switch protocols. The HTTP request
// never supplies a username, destination, password or command. sshd receives
// the original TCP socket, preserving Match Address and local port policies.
func (s *Session) serveSSHUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Close || r.URL.IsAbs() ||
		len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Connection")) != 1 || !strings.EqualFold(r.Header.Get("Connection"), "Upgrade") ||
		len(r.Header.Values("Upgrade")) != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), sshProtocol) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || s.direct.sealed.authorize(r.Header.Get("Authorization"), r.Method, r.RequestURI, time.Now().Unix()) == nil || !s.allowed() {
		s.audit("SSH/HTTP denied")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	// No pipelining or request bytes may be reinterpreted as the SSH banner.
	prefix, ok := conn.(*prefixedConn)
	if !ok || rw.Reader.Buffered() != 0 || rw.Writer.Buffered() != 0 || prefix.r.Buffered() != 0 {
		conn.Close()
		return
	}
	c, ok := prefix.Conn.(*tracked)
	if !ok || c.s != s {
		conn.Close()
		return
	}
	s.handleLogin(s.direct.login, c, true)
}

func sendSSHUpgrade(conn *net.TCPConn) bool {
	if conn.SetWriteDeadline(time.Now().Add(3*time.Second)) != nil {
		return false
	}
	_, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+sshProtocol+"\r\nCache-Control: no-store\r\n\r\n")
	return err == nil && conn.SetDeadline(time.Time{}) == nil
}
