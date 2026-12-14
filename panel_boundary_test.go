package main

import (
	"net/http"
	"strings"
	"testing"
	awgconf "vpnguard/internal/provider/amnezia"
)

func TestPanelRequiresTokenOnLoopback(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "")
	t.Setenv("VPNGUARD_LOCAL_AUTH", "")
	token := webToken()
	if token == "" {
		t.Fatal("no panel token")
	}
	h := webHandler("127.0.0.1:8765")
	for _, tc := range []struct {
		path, method, body string
	}{
		{"/api/state", http.MethodGet, ""},
		{"/api/do", http.MethodPost, `{"module":"wg","action":"showconf"}`},
		{"/api/set", http.MethodPost, `{"module":"wg","key":"wg.keepalive","value":"26"}`},
	} {
		request := func(credential string) *recorder {
			r, err := http.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			r.RemoteAddr = "127.0.0.1:4567"
			r.Header.Set("X-VG", "1")
			r.Header.Set("X-VG-Token", credential)
			w := &recorder{}
			h.ServeHTTP(w, r)
			return w
		}
		if w := request(""); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token returned %d", tc.path, w.Code)
		}
		if w := request(token); w.Code != http.StatusOK || !strings.Contains(w.body.String(), `"ok":true`) {
			t.Fatalf("%s with token returned %d", tc.path, w.Code)
		}
	}

	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	r, _ := http.NewRequest(http.MethodGet, "/api/state", nil)
	r.RemoteAddr = "[::1]:4567"
	g := &authThrottle{}
	if code, _ := g.panelAccess(r); code != 0 {
		t.Fatalf("explicit insecure opt-in rejected: %d", code)
	}
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	if code, _ := g.panelAccess(r); code != http.StatusUnauthorized {
		t.Fatal("insecure opt-in also bypassed forwarded authentication")
	}
}

func TestManagedWireGuardRejectsShellHooks(t *testing.T) {
	setup(t)
	for _, field := range []string{"PreUp", "PostUp", "PreDown", "PostDown"} {
		line := "\n  " + field + " = true\n"
		conf := strings.Replace(wgMod.conf(true), "[Interface]\n", "[Interface]"+line, 1)
		if _, err := wgMod.Do("editconf", map[string]string{"text": conf}); err == nil {
			t.Fatalf("WG accepted %s", field)
		}
		if _, err := awgconf.Normalize("[Interface]" + line + "PrivateKey = key\n[Peer]\nPublicKey = key\nEndpoint = example.invalid:1"); err == nil {
			t.Fatalf("AWG accepted %s", field)
		}
	}
}
