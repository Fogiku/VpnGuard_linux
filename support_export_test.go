package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSupportExport(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", "")
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	token := "panel-test-secret"
	remote := "remote-test-secret"
	if err := setConfigValues(map[string]string{"web.token": token, "remote.token": remote}); err != nil {
		t.Fatal(err)
	}
	handler := webHandler("127.0.0.1:8765")
	call := func(auth, xvg bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/support/export", strings.NewReader("{}"))
		r.RemoteAddr = "127.0.0.1:11111"
		if auth {
			r.Header.Set("X-VG-Token", token)
		}
		if xvg {
			r.Header.Set("X-VG", "1")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if call(false, true).Code != 401 || call(true, false).Code == 200 {
		t.Fatal("missing authentication or CSRF check")
	}
	w := call(true, true)
	var out struct {
		OK     bool
		Result map[string]any
	}
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.OK || out.Result["agent"] == nil || out.Result["resources"] == nil || out.Result["buildID"] != Version || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("invalid report")
	}
	for _, v := range []string{token, remote, "PRIVATE KEY", "Authorization", "login.tailscale.com"} {
		if strings.Contains(w.Body.String(), v) {
			t.Fatal("secret exported")
		}
	}
	if supportRunning() || remoteOn() || tailscaleEnabled() {
		t.Fatal("export opened access")
	}
	t.Setenv("VPNGUARD_SUPPORT_DIR", "off")
	if !strings.Contains(call(true, true).Body.String(), "запрещена") {
		t.Fatal("export bypassed service lock")
	}
}

func TestQuickSupportBoundaries(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", "")
	if err := setConfigValues(map[string]string{"remote.enabled": "true", "remote.token": "1234567890123456", "remote.until": time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if _, e := remMod.openWebTail("", "", 0, 0, true); e == nil || !remoteOn() {
		t.Fatal("interrupted existing access")
	}
	t.Setenv("VPNGUARD_SUPPORT_DIR", "off")
	if _, e := remMod.openWebTail("", "", 0, 0, true); e == nil || supportRunning() {
		t.Fatal("override ignored")
	}
}
