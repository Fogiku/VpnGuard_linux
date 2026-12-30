package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vpnguard/internal/support"
)

func TestDirectPolicy(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", "")
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	if err := setCfg("web.token", "direct-panel-only"); err != nil {
		t.Fatal(err)
	}
	api := webHandler("127.0.0.1:8765")
	call := func(auth, csrf bool) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/support/direct", strings.NewReader(`{"operation":"addresses"}`))
		r.RemoteAddr = "127.0.0.1:5678"
		if auth {
			r.Header.Set("X-VG-Token", "direct-panel-only")
		}
		if csrf {
			r.Header.Set("X-VG", "1")
		}
		api.ServeHTTP(w, r)
		return w
	}
	if call(false, true).Code != 401 || call(true, false).Code != 403 || !strings.Contains(call(true, true).Body.String(), "симуляторе") {
		t.Fatal("panel guard failed")
	}
	o := support.DirectOptions{Mode: "http", Hours: 1, Digest: strings.Repeat("12", 32)}
	for _, lock := range []string{"off", t.TempDir()} {
		t.Setenv("VPNGUARD_SUPPORT_DIR", lock)
		if _, err := remMod.openDirect(o); err == nil {
			t.Fatal("service override ignored")
		}
	}
	if supportRunning() {
		t.Fatal("unexpected session")
	}
}
