package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

const webSSHTarget = "127.0.0.1:22"

var (
	webSSHSlots    = make(chan struct{}, 3)
	webSSHAttempts authThrottle
	webSSHUser     = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$`)
)

func webSSHEnabled() bool {
	return !Sim && supportMode() != "off" && os.Getenv("VPNGUARD_WEB_SSH") == "1"
}

func webSSHOrigin(r *http.Request) bool {
	scheme := "https"
	if r.TLS == nil {
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !net.ParseIP(peer).IsLoopback() || (host != "localhost" && !net.ParseIP(strings.Trim(host, "[]")).IsLoopback()) ||
			r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" {
			return false
		}
		scheme = "http"
	}
	return r.Header.Get("Origin") == scheme+"://"+r.Host
}

type webSSHLogin struct {
	User       string `json:"user"`
	Password   string `json:"password"`
	PrivateKey string `json:"privateKey"`
	Passphrase string `json:"passphrase"`
	Rows       int    `json:"rows"`
	Columns    int    `json:"columns"`
}

func webSSHSize(rows, columns int) bool {
	return rows >= 5 && rows <= 160 && columns >= 20 && columns <= 320
}

func localSSHHostKeys() ssh.HostKeyCallback {
	var keys []ssh.PublicKey
	for _, name := range []string{"ed25519", "ecdsa", "rsa"} {
		content, err := os.ReadFile("/etc/ssh/ssh_host_" + name + "_key.pub")
		if err == nil {
			if key, _, _, _, err := ssh.ParseAuthorizedKey(content); err == nil {
				keys = append(keys, key)
			}
		}
	}
	return func(_ string, _ net.Addr, offered ssh.PublicKey) error {
		for _, k := range keys {
			if bytes.Equal(k.Marshal(), offered.Marshal()) {
				return nil
			}
		}
		return errors.New("ключ локального SSH-сервера не совпал")
	}
}

func sshLoginConfig(login webSSHLogin) (*ssh.ClientConfig, error) {
	if !webSSHUser.MatchString(login.User) {
		return nil, errors.New("нужно имя локальной учётной записи Linux")
	}
	account, err := user.Lookup(login.User)
	if err != nil || account.Uid == "0" {
		return nil, errors.New("доступна существующая учётная запись Linux с UID, отличным от 0")
	}
	if !webSSHSize(login.Rows, login.Columns) ||
		len(login.Password) > 1024 || len(login.Passphrase) > 1024 || len(login.PrivateKey) > 32<<10 ||
		(login.Password == "") == (login.PrivateKey == "") {
		return nil, errors.New("укажите пароль SSH или приватный ключ")
	}
	var method ssh.AuthMethod
	if login.PrivateKey == "" {
		method = ssh.Password(login.Password)
	} else {
		var signer ssh.Signer
		if login.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(login.PrivateKey), []byte(login.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(login.PrivateKey))
		}
		if err != nil {
			return nil, errors.New("SSH-ключ или пароль ключа не принят")
		}
		method = ssh.PublicKeys(signer)
	}
	return &ssh.ClientConfig{User: login.User, Auth: []ssh.AuthMethod{method}, HostKeyCallback: localSSHHostKeys()}, nil
}

func dialWebSSH(ctx context.Context, address string, config *ssh.ClientConfig) (*ssh.Client, net.Conn, error) {
	dialer := net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp4", address)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	sshConn, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	// The deadline also bounds channel creation, PTY negotiation and Shell.
	return ssh.NewClient(sshConn, channels, requests), conn, nil
}

type webSSHOutput struct {
	socket *websocket.Conn
	mu     sync.Mutex
}

func (out *webSSHOutput) send(kind int, data []byte) error {
	out.mu.Lock()
	defer out.mu.Unlock()
	_ = out.socket.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := out.socket.WriteMessage(kind, data); err != nil {
		_ = out.socket.Close()
		return err
	}
	return nil
}

func (out *webSSHOutput) Write(data []byte) (int, error) {
	if err := out.send(websocket.BinaryMessage, data); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (out *webSSHOutput) status(state, detail string) {
	data, _ := json.Marshal(map[string]string{"state": state, "detail": detail})
	_ = out.send(websocket.TextMessage, data)
}

func serveWebSSH(w http.ResponseWriter, r *http.Request) {
	switch {
	case !panelSessionValid(r, webToken()):
		http.Error(w, "нужен вход в панель", http.StatusUnauthorized)
		return
	case !webSSHEnabled(), !webSSHOrigin(r):
		http.Error(w, "SSH-консоль недоступна на этом адресе", http.StatusForbidden)
		return
	}
	select {
	case webSSHSlots <- struct{}{}:
		defer func() { <-webSSHSlots }()
	default:
		http.Error(w, "достигнут предел активных SSH-сеансов", http.StatusTooManyRequests)
		return
	}
	// net/http.Shutdown does not wait for upgraded connections.
	leave, ok := workers.Enter()
	if !ok {
		http.Error(w, "агент останавливается", http.StatusServiceUnavailable)
		return
	}
	defer leave()
	upgrader := websocket.Upgrader{CheckOrigin: webSSHOrigin, HandshakeTimeout: 5 * time.Second}
	socket, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer socket.Close()
	stop := context.AfterFunc(r.Context(), func() { socket.Close() })
	defer stop()
	output := &webSSHOutput{socket: socket}
	socket.SetReadLimit(48 << 10)
	_ = socket.SetReadDeadline(time.Now().Add(5 * time.Second))
	kind, data, err := socket.ReadMessage()
	if err != nil || kind != websocket.TextMessage {
		return
	}
	var login webSSHLogin
	err = json.Unmarshal(data, &login)
	clear(data)
	if err != nil {
		output.status("error", "неверный запрос подключения")
		return
	}
	config, err := sshLoginConfig(login)
	login.Password, login.PrivateKey, login.Passphrase = "", "", ""
	if err != nil {
		output.status("error", err.Error())
		return
	}
	attempt, retry := webSSHAttempts.begin(r.RemoteAddr, time.Now())
	if retry != 0 {
		output.status("error", "Слишком много попыток SSH-входа. Повторите позже.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Hour)
	defer cancel()
	client, raw, err := dialWebSSH(ctx, webSSHTarget, config)
	config.Auth = nil
	if err != nil {
		output.status("error", "Локальный SSH-сервер недоступен, ключ сервера изменился или вход отклонён")
		return
	}
	webSSHAttempts.succeeded(attempt)
	defer client.Close()
	Log("INFO", "Веб SSH: открыт сеанс %s", login.User)
	defer Log("INFO", "Веб SSH: закрыт сеанс %s", login.User)
	if err := serveWebSSHTerminal(ctx, socket, output, client, raw, login, func() bool {
		return webSSHEnabled() && panelSessionValid(r, webToken())
	}); err != nil {
		output.status("error", "SSH-сеанс завершён или терминал недоступен")
	}
}

func serveWebSSHTerminal(ctx context.Context, socket *websocket.Conn, out *webSSHOutput, client *ssh.Client, raw net.Conn, login webSSHLogin, allowed func() bool) error {
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	input, err := session.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	defer func() { _ = raw.SetDeadline(time.Now()) }()
	session.Stdout, session.Stderr = out, out
	if err := session.RequestPty("xterm-256color", login.Rows, login.Columns, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		return err
	}
	if err := session.Shell(); err != nil {
		return err
	}
	_ = raw.SetDeadline(time.Time{})
	_ = socket.SetReadDeadline(time.Now().Add(time.Minute))
	socket.SetPongHandler(func(string) error { return socket.SetReadDeadline(time.Now().Add(time.Minute)) })
	socket.SetReadLimit(16 << 10)
	out.status("connected", "SSH-сеанс подключён")
	readDone := make(chan error, 1)
	var pumps sync.WaitGroup
	defer func() { raw.Close(); socket.Close(); pumps.Wait() }()
	pumps.Go(func() { readDone <- readWebSSHInput(socket, session, input) })
	sshDone := make(chan error, 1)
	pumps.Go(func() { sshDone <- session.Wait() })
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readDone:
			return err
		case <-sshDone:
			out.status("closed", "SSH-сеанс завершён")
			return nil
		case <-tick.C:
			if !allowed() {
				return errors.New("сеанс панели завершён")
			}
			if err := socket.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				return err
			}
		}
	}
}

func readWebSSHInput(socket *websocket.Conn, session *ssh.Session, input io.Writer) error {
	for {
		kind, data, err := socket.ReadMessage()
		if err != nil {
			return err
		}
		if kind == websocket.BinaryMessage {
			if _, err := input.Write(data); err != nil {
				return err
			}
			continue
		}
		var size struct{ Rows, Columns int }
		if kind != websocket.TextMessage || json.Unmarshal(data, &size) != nil || !webSSHSize(size.Rows, size.Columns) {
			return errors.New("неверный размер терминала")
		}
		if err := session.WindowChange(size.Rows, size.Columns); err != nil {
			return err
		}
	}
}
