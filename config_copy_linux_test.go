package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigCopyBoundaryAndRestore(t *testing.T) {
	const token = "test-only-panel-password"
	const secret = "settings-copy-secret-01"
	prev, old := Sim, lastCopyCheck.Swap(nil)
	Sim = false
	t.Cleanup(func() { Sim = prev; lastCopyCheck.Store(old) })
	panel := authTestHandler(t, map[string]string{"web.token": token})
	root := t.TempDir()
	export := exportConfigCopy(&authThrottle{}, root)
	config := []byte(`{"web.token":"test-only-panel-password","modules.wg":"false"}`)
	if err := os.WriteFile(filepath.Join(DataDir, "config.json"), config, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	t.Setenv("VPNGUARD_LOCAL_AUTH", "")
	for _, path := range []string{"backup/export", "backup/check"} {
		r := httptest.NewRequest("POST", "http://localhost/api/"+path, strings.NewReader("{}"))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-VG", "1")
		r.Header.Set("Origin", "http://localhost")
		rec := httptest.NewRecorder()
		panel.ServeHTTP(rec, r)
		if rec.Code != 401 {
			t.Fatal("anonymous", path, rec.Code)
		}
	}
	request := func(url, origin, credential, pass string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]string{"token": credential, "password": pass})
		r := httptest.NewRequest("POST", url+"/api/backup/export", bytes.NewReader(raw))
		r.RemoteAddr = "192.0.2.3:1234"
		r.Header.Set("Origin", origin)
		r.Header.Set("X-VG", "1")
		r.AddCookie(&http.Cookie{Name: "vg", Value: sessionCookie(token, "4102444800")})
		rec := httptest.NewRecorder()
		export(rec, r)
		return rec
	}
	const tls = "https://gateway.test"
	for _, tc := range []struct {
		url, origin, user, pass string
		code                    int
	}{
		{"http://gateway.test", "http://gateway.test", token, secret, 403},
		{tls, "https://wrong.test", token, secret, 403},
		{tls, tls, "incorrect", secret, 401},
		{tls, tls, token, token, 400},
		{tls, tls, token, "short", 400},
	} {
		got := request(tc.url, tc.origin, tc.user, tc.pass)
		if got.Code != tc.code || strings.Contains(got.Body.String(), secret) {
			t.Fatal("wrong boundary", got.Code, got.Body.String())
		}
	}
	unlock, err := lockRouteFiles()
	if err != nil {
		t.Fatal(err)
	}
	blocked := request(tls, tls, token, secret)
	unlock()
	if blocked.Code != 409 {
		t.Fatal("route transaction was ignored")
	}
	start := time.Now()
	rec := request(tls, tls, token, secret)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" || bytes.Contains(rec.Body.Bytes(), []byte(token)) {
		t.Fatal("export failed", rec.Code)
	}
	file := filepath.Join(root, "test.vgcopy")
	if err := os.WriteFile(file, rec.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "restored")
	if err := unpackCopy(file, "", strings.NewReader(secret+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := unpackCopy(file, dst, strings.NewReader("wrong password")); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("target created before authentication")
	}
	if err := unpackCopy(file, dst, strings.NewReader(secret+"\n")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dst, "data/config.json"))
	if err != nil || !bytes.Equal(b, config) {
		t.Fatal("content changed")
	}
	t.Logf("synthetic capture, encryption, verification, extraction and readback %s", time.Since(start))
	data, e, err := makeConfigCopy(t.Context(), nil, root)
	if err != nil || data != nil || e.Mode != "memoryTest" || e.Files != 1 {
		t.Fatal("memory test", err)
	}
	raw, _ := json.Marshal(lastCopyCheck.Load())
	if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte("config.json")) {
		t.Fatal("secret in report")
	}
}
