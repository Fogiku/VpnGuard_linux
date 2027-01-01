package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"

	"vpnguard/internal/panelapi"
	"vpnguard/internal/support"
)

const ownerPath = "/api/support/owner"

// One short-lived box key per attempt. Neither the panel token nor a report
// credential grants Linux access. Only a logged-in, same-origin browser can
// submit a single encrypted operation. Never log or persist the envelope.
type ownerGrant struct {
	binding [32]byte
	private *[32]byte
	expires time.Time
}
type ownerPortal struct {
	mu     sync.Mutex
	grants map[string]*ownerGrant
}

func newOwnerPortal() *ownerPortal { return &ownerPortal{grants: make(map[string]*ownerGrant)} }

func (p *ownerPortal) discard(id string, g *ownerGrant) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.grants[id] == g {
		delete(p.grants, id)
		clear(g.private[:])
	}
}
func (p *ownerPortal) issue(binding [32]byte) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.grants) >= 12 {
		return "", errors.New("слишком много подтверждений, повторите через минуту")
	}
	pub, private, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return "", errors.New("не удалось создать одноразовый запрос")
	}
	id := base64.StdEncoding.EncodeToString(pub[:])
	g := &ownerGrant{binding, private, time.Now().Add(time.Minute)}
	p.grants[id] = g
	time.AfterFunc(time.Minute, func() { p.discard(id, g) })
	return id, nil
}

type ownerEnvelope struct {
	Operation          string
	Challenge          string
	Public, Nonce, Box []byte
}
type ownerAction struct {
	Operation, Mode, Confirm, Minutes, Login, Bind, ReplyVia, External, Operator, Digest, SessionKey, Password string
}

func strictOwnerJSON(r io.Reader, v any) bool {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}
func (p *ownerPortal) unpack(binding [32]byte, e ownerEnvelope) (ownerAction, bool) {
	p.mu.Lock()
	g := p.grants[e.Challenge]
	if g == nil || g.binding != binding {
		p.mu.Unlock()
		return ownerAction{}, false
	}
	delete(p.grants, e.Challenge)
	p.mu.Unlock()
	defer clear(g.private[:])
	if e.Operation != "confirm" || !time.Now().Before(g.expires) || len(e.Public) != 32 || len(e.Nonce) != 24 || len(e.Box) > 8192 {
		return ownerAction{}, false
	}
	raw, ok := box.Open(nil, e.Box, (*[24]byte)(e.Nonce), (*[32]byte)(e.Public), g.private)
	if !ok {
		return ownerAction{}, false
	}
	defer clear(raw)
	var a ownerAction
	if !strictOwnerJSON(bytes.NewReader(raw), &a) {
		return ownerAction{}, false
	}
	return a, true
}

func ownerOrigin(r *http.Request) bool {
	if r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" {
		return false
	}
	if webSSHOrigin(r) {
		return true
	}
	// Existing installations may serve the panel over HTTP. Only accept the
	// boxed login from a directly attached private subnet on the same IP.
	if r.TLS != nil || r.Header.Get("Origin") != "http://"+r.Host {
		return false
	}
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if !ok || err != nil {
		return false
	}
	local := addr.AddrPort().Addr().Unmap()
	remote := peer.Addr().Unmap()
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !local.Is4() || !local.IsPrivate() || !remote.IsPrivate() || host != local.String() {
		return false
	}
	addrs, _ := net.InterfaceAddrs()
	for _, dev := range addrs {
		if prefix, err := netip.ParsePrefix(dev.String()); err == nil && prefix.Addr() == local && prefix.Contains(remote) {
			return true
		}
	}
	return false
}

func (p *ownerPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reject := func(msg string) { panelapi.JSON(w, map[string]string{"error": msg}) }
	if !panelSessionValid(r, webToken()) {
		reject("снова войдите в панель")
		return
	}
	if r.Method != "POST" || r.RequestURI != ownerPath || r.Header.Get("X-VG") != "1" || !ownerOrigin(r) {
		reject("подтверждение доступно через HTTPS панели или напрямую по её IP из доверенной локальной сети")
		return
	}
	if Sim || !webTailMode() || os.Getenv("VPNGUARD_WEB_SSH") == "0" || supportRunning() || remoteOn() || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		reject("подтверждение недоступно. Проверьте ограничения службы и закройте другие сеансы")
		return
	}
	var e ownerEnvelope
	if !strictOwnerJSON(http.MaxBytesReader(w, r.Body, 16<<10), &e) {
		reject("неверный запрос подтверждения")
		return
	}
	c, _ := r.Cookie("vg")
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	binding := sha256.Sum256([]byte(c.Value + "\x00" + peer + "\x00" + r.Header.Get("Origin")))
	if e.Operation == "challenge" {
		if !allow("support.owner.begin", 12, time.Minute) {
			reject(authLimitMessage)
			return
		}
		id, err := p.issue(binding)
		if err != nil {
			reject(err.Error())
			return
		}
		panelapi.JSON(w, map[string]any{"result": map[string]string{"challenge": id}})
		return
	}
	a, ok := p.unpack(binding, e)
	if !ok {
		reject("подтверждение недействительно, повторите вход")
		return
	}
	o, err := a.options()
	if err != nil {
		reject("проверьте имя пользователя, пароль и срок сеанса")
		return
	}
	if !allow("support.owner.login", 5, time.Minute) {
		reject("слишком много подтверждений, повторите через минуту")
		return
	}
	attempt, retry := webSSHAttempts.begin(r.RemoteAddr, time.Now())
	if retry != 0 {
		reject(authLimitMessage)
		return
	}
	select {
	case webSSHSlots <- struct{}{}:
		defer func() { <-webSSHSlots }()
	default:
		reject("достигнут предел проверок SSH")
		return
	}
	o, err = verifyLocalOwner(r.Context(), o, a.Password)
	a.Password = ""
	if err != nil {
		remMod.supportAudit("OpenSSH denied")
		reject(err.Error())
		return
	}
	webSSHAttempts.succeeded(attempt)
	if r.Context().Err() != nil || !panelSessionValid(r, webToken()) || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		reject("подтверждение отменено, повторите вход")
		return
	}
	info, err := remMod.openDirect(o)
	if err != nil {
		reject(err.Error())
		return
	}
	panelapi.JSON(w, map[string]any{"ok": true, "result": info})
}

func (a ownerAction) options() (support.DirectOptions, error) {
	n, err := strconv.ParseUint(a.Minutes, 10, 16)
	if err != nil || len(a.Minutes) > 4 || n < 1 || n > 1440 || a.Operation != "open" || a.Mode != "combined" || a.Confirm != "owner-once" || a.Login == "root" || !webSSHUser.MatchString(a.Login) || a.Password == "" || len(a.Password) > 1024 || a.SessionKey == "" || len(a.SessionKey) > 128 || len(a.Digest) != 64 || len(a.Operator) != 44 {
		return support.DirectOptions{}, support.ErrConfig
	}
	return support.DirectOptions{Mode: "combined", Login: a.Login, Minutes: int(n), SessionKey: a.SessionKey, Bind: a.Bind, External: a.External, ReplyVia: a.ReplyVia, Digest: a.Digest, Operator: a.Operator, Access: support.DiagnosticsAccess{Read: supportRead, Check: supportCheck}}, nil
}

func verifyLocalOwner(ctx context.Context, o support.DirectOptions, password string) (support.DirectOptions, error) {
	denied := errors.New("OpenSSH не подтвердил вход. Проверьте имя, пароль Linux и разрешение входа по паролю на 127.0.0.1:22")
	config, err := sshLoginConfig(webSSHLogin{User: o.Login, Password: password, Rows: 24, Columns: 80})
	if err != nil {
		return support.DirectOptions{}, denied
	}
	// Do not accept a server that admits users without authentication.
	asked := false
	config.Auth = []ssh.AuthMethod{ssh.PasswordCallback(func() (string, error) { asked = true; return password, nil })}
	client, raw, err := dialWebSSH(ctx, webSSHTarget, config)
	config.Auth = nil
	password = ""
	if err != nil {
		var netErr *net.OpError
		if errors.As(err, &netErr) && netErr.Op == "dial" {
			return support.DirectOptions{}, errors.New("нет связи с локальным OpenSSH на 127.0.0.1:22. Проверьте службу SSH на шлюзе")
		}
		return support.DirectOptions{}, denied
	}
	defer client.Close()
	if !asked {
		return support.DirectOptions{}, denied
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	return support.WithVerifiedOwner(ctx, o, client)
}
