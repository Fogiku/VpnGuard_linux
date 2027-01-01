package support

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestSSHUpgradePolicy(t *testing.T) {
	ip := netip.MustParseAddr("192.168.10.4")
	auth := []byte("temporary-test-material")
	s := &Session{until: time.Now().Add(time.Minute), audit: func(string) {}, direct: &directAccess{
		mode: "combined", route: &replyRoute{}, bind: ip, device: 1, interfaces: func() map[netip.Addr]int { return map[netip.Addr]int{ip: 1} },
		login: &systemLogin{keys: "temporary"}, sealed: &sealedHTTP{auth: auth, seen: map[string]int64{}},
	}}
	header := func(path string) string {
		now := time.Now().Unix()
		nonce := "11111111111111111111111111111111"
		mac := hmac.New(sha256.New, auth)
		fmt.Fprintf(mac, "GET\n%s\n%d\n%s", path, now, nonce)
		return fmt.Sprintf("VG1 %d.%s.%x", now, nonce, mac.Sum(nil))
	}
	sig := header(sshUpgradePath)
	check := func(code int, token string, change func(*http.Request)) {
		t.Helper()
		r := httptest.NewRequest("GET", sshUpgradePath, nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", sshProtocol)
		r.Header.Set("Authorization", token)
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		s.serveHTTP(w, r)
		if w.Code != code {
			t.Fatalf("received %d, expected %d", w.Code, code)
		}
	}
	check(404, sig, nil)
	s.direct.sshUpgrade = true
	s.direct.mode = "sealed"
	check(404, sig, nil)
	s.direct.mode = "combined"
	check(401, "", nil)
	check(401, header(Path), nil)
	check(401, sig, func(r *http.Request) { r.Header.Add("Authorization", sig) })
	check(404, sig, func(r *http.Request) { r.ContentLength = 3 })
	check(404, sig, func(r *http.Request) { r.RequestURI += "?login=other" })
	check(400, sig, func(r *http.Request) { r.Header.Set("Origin", "http://example.org") })
	check(400, sig, func(r *http.Request) { r.Header.Set("Upgrade", "websocket") })
	check(400, sig, func(r *http.Request) { r.Method = "POST" })
	// A recorder has no network socket. Only an approved, fresh request gets this far.
	check(500, sig, nil)
	check(401, sig, nil)
	s.direct.sealed.seen = map[string]int64{}
	s.until = time.Now().Add(-time.Second)
	check(401, sig, nil)
}
