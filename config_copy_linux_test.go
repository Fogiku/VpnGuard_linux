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
	prev, old := Sim, copyHistory.Swap(nil)
	Sim = false
	t.Cleanup(func() { Sim = prev; copyHistory.Store(old) })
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
	verify := func(origin, user, pass string, blob []byte) *httptest.ResponseRecorder {
		t.Helper()
		credentials, _ := json.Marshal(map[string]string{"token": user, "password": pass})
		r := httptest.NewRequest("POST", origin+"/api/backup/verify", bytes.NewReader(append(append(credentials, '\n'), blob...)))
		r.RemoteAddr = "192.0.2.3:1234"
		r.Header.Set("Origin", origin)
		r.Header.Set("X-VG", "1")
		w := httptest.NewRecorder()
		panel.ServeHTTP(w, r)
		return w
	}
	for _, v := range []struct {
		origin, user, pass string
		corrupt            bool
		code               int
	}{
		{"http://gateway.test", token, secret, false, 403},
		{tls, "wrong", secret, false, 401},
		{tls, token, "incorrect-archive-password", false, 400},
		{tls, token, secret, true, 400},
		{tls, token, secret, false, 200},
	} {
		blob := bytes.Clone(rec.Body.Bytes())
		if v.corrupt {
			blob[len(blob)-1] ^= 1
		}
		w := verify(v.origin, v.user, v.pass, blob)
		if w.Code != v.code || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), "config.json") {
			t.Fatal("archive boundary", w.Code)
		}
		if (v.code == 200) != (currentCopyRecords().archive != nil) {
			t.Fatal("wrong archive evidence")
		}
	}
	if match := currentCopyRecords().archive.MatchesLastExport; match == nil || !*match {
		t.Fatal("just exported file must match")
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
	var report coreReport
	report.recordCopies(currentCopyRecords())
	if report.LastCopy != e || report.LastExport == nil || report.LastExport.Mode != "encryptedExport" ||
		report.LastExport == e || report.LastArchive == nil {
		t.Fatal("memory test must preserve independent export and archive records")
	}
	raw, _ := json.Marshal(report)
	if !bytes.Contains(raw, []byte(`"lastConfigExport"`)) || bytes.Contains(raw, []byte("exportDigest")) {
		t.Fatal("invalid public export summary")
	}
	if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte("config.json")) {
		t.Fatal("secret in report")
	}

	if match := currentCopyRecords().archive.MatchesLastExport; match == nil || !*match {
		t.Fatal("memory test must not replace the export or verification")
	}
	second := request(tls, tls, token, secret)
	previousExport := report.LastExport
	report.recordCopies(currentCopyRecords())
	if second.Code != 200 || report.LastArchive != nil || report.LastExport == previousExport || report.LastExport != report.LastCopy {
		t.Fatal("new export must invalidate old verification")
	}
	// The same settings encrypted twice must still be distinguishable.
	for _, tc := range []struct {
		file []byte
		want string
	}{
		{rec.Body.Bytes(), "false"},
		{second.Body.Bytes(), "true"},
		{nil, "null"},
	} {
		if tc.file == nil {
			copyHistory.Store(nil) // agent restart
			report.recordCopies(currentCopyRecords())
			if report.LastExport != nil || report.LastArchive != nil || report.LastCopy != nil {
				t.Fatal("retained copy records after restart")
			}
			tc.file = second.Body.Bytes()
		}
		w := verify(tls, token, secret, tc.file)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"matchesLastExport":`+tc.want) ||
			strings.Contains(w.Body.String(), "digest") || strings.Contains(w.Body.String(), "config.json") {
			t.Fatalf("expected match %s, status %d", tc.want, w.Code)
		}
	}
}
