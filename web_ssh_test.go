package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func TestWebSSHOriginAndAccount(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/ssh/terminal", nil)
	request.RemoteAddr = "127.0.0.1:57000"
	request.Header.Set("Origin", "http://127.0.0.1:8765")
	if !webSSHOrigin(request) {
		t.Fatal("local SSH forwarding should be available on loopback")
	}
	request.Header.Set("X-Forwarded-For", "192.168.1.9")
	if webSSHOrigin(request) {
		t.Fatal("HTTP reverse proxy accepted SSH credentials")
	}
	request = httptest.NewRequest(http.MethodGet, "https://gateway.test/api/ssh/terminal", nil)
	request.Header.Set("Origin", "https://other.test")
	if webSSHOrigin(request) {
		t.Fatal("cross-origin SSH upgrade accepted")
	}
	request.Header.Set("Origin", "https://gateway.test")
	if !webSSHOrigin(request) {
		t.Fatal("same-origin HTTPS rejected")
	}
	if _, err := sshLoginConfig(webSSHLogin{User: "root", Password: "sample", Rows: 24, Columns: 80}); err == nil {
		t.Fatal("root SSH login accepted")
	}
}

func TestWebSSHPTYRoundTrip(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if meta.User() != "fixture" || string(password) != "test-credential" {
			return nil, &ssh.ServerAuthError{}
		}
		return nil, nil
	}}
	serverConfig.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		server, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		for next := range channels {
			channel, actions, err := next.Accept()
			if err != nil {
				return
			}
			defer channel.Close()
			for action := range actions {
				_ = action.Reply(action.Type == "pty-req" || action.Type == "shell", nil)
				if action.Type == "shell" {
					input := make([]byte, 32)
					n, err := channel.Read(input)
					if err == nil {
						_, _ = channel.Write(append([]byte("fixture: "), input[:n]...))
					}
					return
				}
			}
		}
	}()
	clientConfig := &ssh.ClientConfig{User: "fixture", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Auth: []ssh.AuthMethod{ssh.Password("test-credential")}}
	done := make(chan error, 1)
	handler := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		socket, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			done <- err
			return
		}
		defer socket.Close()
		client, raw, err := dialWebSSH(r.Context(), listener.Addr().String(), clientConfig)
		if err != nil {
			done <- err
			return
		}
		defer client.Close()
		done <- serveWebSSHTerminal(r.Context(), socket, &webSSHOutput{socket: socket}, client, raw,
			webSSHLogin{Rows: 24, Columns: 80}, func() bool { return true })
	}))
	defer handler.Close()
	browser, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(handler.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer browser.Close()
	_ = browser.SetReadDeadline(time.Now().Add(5 * time.Second))
	if kind, data, err := browser.ReadMessage(); kind != websocket.TextMessage || !strings.Contains(string(data), "connected") || err != nil {
		t.Fatal(kind, string(data), err)
	}
	if err := browser.WriteMessage(websocket.BinaryMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if kind, data, err := browser.ReadMessage(); kind != websocket.BinaryMessage || string(data) != "fixture: hello" || err != nil {
		t.Fatal(kind, string(data), err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("terminal did not close when its SSH session ended")
	}
}

func TestWebSSHUnavailableRequiresRealPanelSession(t *testing.T) {
	setup(t)
	gatewayConfig.values["web.token"] = "example-test-token"
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	t.Setenv("VPNGUARD_LOCAL_AUTH", "")
	handler := webHandler("127.0.0.1:8765")
	record := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/ssh/terminal", nil)
	request.RemoteAddr = "127.0.0.1:40100"
	handler.ServeHTTP(record, request)
	if record.Code != 401 {
		t.Fatal(record.Code)
	}
}
