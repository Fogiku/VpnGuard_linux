package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthThrottleGlobalBudgetAndExpiry(t *testing.T) {
	var gate authThrottle
	now := time.Now()
	old, retry := gate.begin("192.0.2.1:8000", now)
	if retry != 0 {
		t.Fatal("first attempt was rejected")
	}

	var accepted atomic.Int32
	var pending sync.WaitGroup
	for i := 1; i < 256; i++ {
		pending.Add(1)
		go func(i int) {
			defer pending.Done()
			if _, retry := gate.begin(fmt.Sprintf("192.0.2.%d:8000", i), now); retry == 0 {
				accepted.Add(1)
			}
		}(i)
	}
	pending.Wait()
	if accepted.Load()+1 != authTotalAttempts || gate.window.total != authTotalAttempts || len(gate.window.peers) > authTotalAttempts {
		t.Fatal("global limit did not bound concurrent checks and retained sources")
	}
	if _, retry := gate.begin("198.51.100.1:8000", now.Add(authWindowDuration-time.Millisecond)); retry != 1 {
		t.Fatalf("remaining delay = %d s, want 1 s", retry)
	}
	fresh, retry := gate.begin("198.51.100.1:8000", now.Add(authWindowDuration))
	if retry != 0 {
		t.Fatal("new window did not admit another attempt")
	}
	gate.succeeded(old)
	if gate.window.total != 1 || len(gate.window.peers) != 1 {
		t.Fatal("late success released a slot in the wrong window")
	}
	gate.succeeded(fresh)
	if gate.window.total != 0 || len(gate.window.peers) != 0 {
		t.Fatal("success kept its slot or source")
	}
}

func TestPanelAuthThrottle(t *testing.T) {
	const pass = "test-panel-password"
	handler := authTestHandler(t, map[string]string{"web.token": pass})
	request := func(method, path, peer, header, form string, cookie *http.Cookie) *recorder {
		r, err := http.NewRequest(method, path, strings.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", "192.0.2.99")
		if header != "" {
			r.Header.Set("X-VG-Token", header)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := &recorder{}
		handler.ServeHTTP(w, r)
		return w
	}
	const login, api, peer = "/api/login", "/api/release-notes", "192.0.2.1:5000"
	for i := 0; i < authPeerAttempts+1; i++ {
		if w := request(http.MethodGet, api, peer, "", "", nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("ordinary anonymous request = %d, want 401", w.Code)
		}
	}
	form := url.Values{"token": {pass}}.Encode()
	w := request(http.MethodPost, login, peer, "", form, nil)
	cookies := (&http.Response{Header: w.Header()}).Cookies()
	if w.Code != http.StatusOK || len(cookies) != 1 || !cookies[0].HttpOnly {
		t.Fatal("successful login did not establish the panel session")
	}
	for i := 0; i < authPeerAttempts; i++ {
		if i%2 == 0 {
			w = request(http.MethodPost, login, peer, "", "token=invalid", nil)
		} else {
			w = request(http.MethodGet, api, "[::ffff:192.0.2.1]:5001", "invalid", "", nil)
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, w.Code)
		}
	}
	w = request(http.MethodPost, login, peer, "", form, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || w.Header().Get("Connection") != "close" || !strings.Contains(w.body.String(), authLimitMessage) {
		t.Fatal("fresh login was not throttled before the credential check")
	}
	if w = request(http.MethodGet, api, peer, "", "", cookies[0]); w.Code != http.StatusOK {
		t.Fatalf("existing panel session = %d, want 200", w.Code)
	}
	if w = request(http.MethodGet, api, "192.0.2.2:5000", pass, "", nil); w.Code != http.StatusOK {
		t.Fatalf("authorized panel request from another source = %d, want 200", w.Code)
	}
}

func TestRemoteAuthThrottle(t *testing.T) {
	const token = "diagnostic-token-fixture"
	handler := authTestHandler(t, map[string]string{
		"remote.enabled": "true", "remote.token": token,
		"remote.until": time.Now().Add(time.Hour).Format(time.RFC3339),
	})
	request := func(path, source, credential string) *recorder {
		r, err := http.NewRequest(http.MethodGet, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.RemoteAddr = source
		r.Header.Set("X-Token", credential)
		w := &recorder{}
		handler.ServeHTTP(w, r)
		return w
	}
	const peer = "192.168.1.1:6000"
	for i := 0; i < authPeerAttempts; i++ {
		if w := request("/status", peer, "invalid"); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, w.Code)
		}
	}
	if w := request("/", peer, token); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("fresh diagnostic request = %d, want 429 with Retry-After", w.Code)
	}
	if w := request("/", "192.168.1.2:6000", token); w.Code != http.StatusOK || !strings.Contains(w.body.String(), "/bundle") {
		t.Fatalf("authorized diagnostic request from another source = %d, want report index", w.Code)
	}
}

func authTestHandler(t *testing.T, settings map[string]string) http.Handler {
	t.Helper()
	oldConfig, oldAddress, oldDir := gatewayConfig.values, listenAddr, DataDir
	oldCount, oldRequests := remMod.n, remMod.reqs
	remMod.reqs = nil
	t.Cleanup(func() {
		gatewayConfig.values, listenAddr, DataDir = oldConfig, oldAddress, oldDir
		remMod.n, remMod.reqs = oldCount, oldRequests
	})
	gatewayConfig.values, DataDir = settings, t.TempDir()
	return webHandler("127.0.0.1:8765")
}
