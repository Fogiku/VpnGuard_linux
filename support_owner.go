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
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"

	"vpnguard/internal/panelapi"
	"vpnguard/internal/support"
)

const ownerDeviceFile = "support-browser.json"

var ownerDeviceMu sync.Mutex

func forgetOwnerDevice() error {
	ownerDeviceMu.Lock()
	defer ownerDeviceMu.Unlock()
	if err := os.Remove(filepath.Join(DataDir, ownerDeviceFile)); err != nil && !os.IsNotExist(err) {
		return errors.New("не удалось удалить разрешение браузера")
	}
	if s := activeSupport.Load(); s != nil && s.DirectMode() == "combined" {
		s.Close()
	}
	return nil
}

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
	SSHUpgrade                                                                                                 bool `json:"sshUpgrade"`
	Device, Signature                                                                                          []byte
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

// Source subnets, address translations and proxy hops do not identify the
// operator. Keep this flow on the authenticated panel origin. Forwarding
// headers never authorize an operation or determine the target SSH server.
func ownerOrigin(r *http.Request) bool {
	if len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Sec-Fetch-Site")) > 1 {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" {
		return false
	}
	raw := r.Header.Get("Origin")
	if raw == "" || raw == "null" {
		return site == "same-origin"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	if u.Scheme == "http" && r.TLS != nil {
		return false
	}
	// A browser over HTTPS can attest a same-origin fetch even when a TLS
	// terminator rewrites Host. Never trust X-Forwarded-Host as evidence.
	if site == "same-origin" && u.Scheme == "https" {
		return true
	}
	host := r.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			host = strings.TrimSuffix(host, ":443")
		} else {
			host = strings.TrimSuffix(host, ":80")
		}
	}
	if !strings.EqualFold(u.Host, host) {
		return false
	}
	if u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback()) {
		remote, _, err := net.SplitHostPort(r.RemoteAddr)
		return err == nil && net.ParseIP(remote).IsLoopback()
	}
	return true
}

func ownerBinding(r *http.Request, cookie string) [32]byte {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		origin = r.Host
	}
	return sha256.Sum256([]byte(cookie + "\x00" + origin))
}

func ownerUnavailable() error {
	switch {
	case Sim:
		return errors.New("в симуляторе вход в Linux недоступен")
	case !webTailMode():
		return errors.New("прямой доступ отключён в настройках службы VpnGuard")
	case os.Getenv("VPNGUARD_WEB_SSH") == "0":
		return errors.New("вход по паролю выключен настройкой VPNGUARD_WEB_SSH=0")
	case supportRunning():
		return errors.New("уже открыт сеанс доступа или проверка порта. Закройте их на странице «Внешний API»")
	case remoteOn():
		return errors.New("включён старый доступ по X-Token. Выключите его в разделе «Удалённая диагностика»")
	}
	if err := requireNoRelease(); err != nil {
		return err
	}
	return requireNoNetplanChange()
}

func (p *ownerPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reject := func(msg string) { panelapi.JSON(w, map[string]string{"error": msg}) }
	if !panelSessionValid(r, webToken()) {
		reject("снова войдите в панель")
		return
	}
	if r.Method != "POST" || r.URL.Path != ownerPath || r.URL.RawQuery != "" || r.Header.Get("X-VG") != "1" {
		reject("обновите страницу «Внешний API» и повторите запрос")
		return
	}
	if !ownerOrigin(r) {
		reject("адрес страницы не совпал с адресом панели. Откройте панель в отдельной вкладке по её обычному адресу")
		return
	}
	var e ownerEnvelope
	if !strictOwnerJSON(http.MaxBytesReader(w, r.Body, 16<<10), &e) {
		reject("неверный запрос подтверждения")
		return
	}
	if e.Operation == "forget" {
		if err := forgetOwnerDevice(); err != nil {
			reject(err.Error())
			return
		}
		panelapi.JSON(w, map[string]any{"result": true})
		return
	}
	if err := ownerUnavailable(); err != nil {
		reject(err.Error())
		return
	}
	c, _ := r.Cookie("vg")
	binding := ownerBinding(r, c.Value)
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
	if a.Confirm == "owner-once" {
		o, err = verifyLocalOwner(r.Context(), o, a.Password)
		a.Password = ""
	}
	if err == nil {
		ownerDeviceMu.Lock()
		defer ownerDeviceMu.Unlock()
		if a.Confirm == "owner-resume" {
			var approved support.BrowserApproval
			if !loadJSON(ownerDeviceFile, &approved) {
				reject("разрешение отозвано. Нажмите «Настроить» и подтвердите вход")
				return
			}
			o, err = approved.Resume(o, binding, e.Challenge, a.Signature)
		}
	}
	if err != nil {
		remMod.supportAudit("OpenSSH denied")
		reject(err.Error())
		return
	}
	webSSHAttempts.succeeded(attempt)
	if err := ownerUnavailable(); err != nil {
		reject(err.Error())
		return
	}
	if r.Context().Err() != nil || !panelSessionValid(r, webToken()) {
		reject("подтверждение отменено, повторите вход")
		return
	}
	info, err := remMod.openDirect(o)
	if err != nil {
		reject(err.Error())
		return
	}
	if len(a.Device) > 0 {
		approved, err := o.Approval(binding, a.Device)
		if err != nil || saveJSON(ownerDeviceFile, approved) != nil {
			if current := activeSupport.Load(); current != nil && current.DirectMode() == "combined" {
				current.Close()
			}
			reject("не удалось сохранить разрешение. Доступ закрыт")
			return
		}
	}
	panelapi.JSON(w, map[string]any{"ok": true, "result": info})
}

func (a ownerAction) options() (support.DirectOptions, error) {
	fresh := a.Confirm == "owner-once" && a.Password != "" && len(a.Password) <= 1024 && len(a.Signature) == 0 && (len(a.Device) == 0 || len(a.Device) == 32)
	resume := a.Confirm == "owner-resume" && a.Password == "" && len(a.Signature) == 64 && len(a.Device) == 0
	n, err := strconv.ParseUint(a.Minutes, 10, 16)
	if err != nil || len(a.Minutes) > 4 || n < 1 || n > 1440 || a.Operation != "open" || a.Mode != "combined" || (!fresh && !resume) || a.Login == "root" || !webSSHUser.MatchString(a.Login) || a.SessionKey == "" || len(a.SessionKey) > 128 || len(a.Digest) != 64 || len(a.Operator) != 44 {
		return support.DirectOptions{}, support.ErrConfig
	}
	return support.DirectOptions{Mode: "combined", SSHUpgrade: a.SSHUpgrade, Login: a.Login, Minutes: int(n), SessionKey: a.SessionKey, Bind: a.Bind, External: a.External, ReplyVia: a.ReplyVia, Digest: a.Digest, Operator: a.Operator, Access: support.DiagnosticsAccess{Read: supportRead, Check: supportCheck}}, nil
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
