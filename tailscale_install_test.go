package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeTailSys struct {
	Sys
	state     string
	installed bool
	calls     []string
	fail      string
	files     map[string]string
	line      func()
}

func (f *fakeTailSys) ReadFile(name string) (string, error) {
	if v, ok := f.files[name]; ok {
		return v, nil
	}
	return "", os.ErrNotExist
}
func (f *fakeTailSys) Run(_ time.Duration, _, name string, args ...string) (string, int) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	if f.fail != "" && strings.Contains(call, f.fail) {
		return "private details", -1
	}
	if name == tailCLI {
		if !f.installed {
			return "missing", -1
		}
		if args[0] == "status" {
			return `{"BackendState":"` + f.state + `","TailscaleIPs":["100.85.0.1"],"AuthURL":"https://untrusted.invalid","PrivateKey":"hidden"}`, 0
		}
		if args[0] == "down" {
			f.state = "Stopped"
		}
	}
	return "", 0
}
func (f *fakeTailSys) Stream(_ time.Duration, _ string, line func(string), name string, args ...string) int {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	line("https://login.tailscale.com/a/good123")
	line("https://login.tailscale.com.evil.invalid/a/evil123")
	line("https://login.tailscale.com/a/bad123?foo=bar")
	f.line()
	f.state = "Running"
	return 0
}

func TestTailscaleSetup(t *testing.T) {
	f := &fakeTailSys{state: "NeedsLogin", installed: true}
	m := &tailManager{progress: tailProgress{Busy: true}}
	f.line = func() {
		view := m.snapshot(f)
		if view.URL != "https://login.tailscale.com/a/good123" {
			t.Fatal("untrusted login URL")
		}
	}
	step := func(string) {}
	if err := m.run(f, "login", step); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, " "), "--accept-dns=false --accept-routes=false") {
		t.Fatal("changed routes or DNS")
	}
	m.progress = tailProgress{}
	view := m.snapshot(f)
	data, _ := json.Marshal(view)
	if view.IP != "100.85.0.1" || strings.Contains(string(data), "hidden") || strings.Contains(string(data), "untrusted") {
		t.Fatal("unsafe or incomplete status")
	}
	f.calls = nil
	for _, op := range []string{"install", "login"} {
		if err := m.run(f, op, step); err != nil {
			t.Fatal(err)
		}
	}
	for _, call := range f.calls {
		if !strings.Contains(call, " status ") {
			t.Fatal("existing node modified")
		}
	}
	if m.start(f, "shell") == nil {
		t.Fatal("unexpected action")
	}
	m.progress.Busy = true
	if m.start(f, "install") == nil {
		t.Fatal("parallel installation")
	}
}

func TestTailscaleInstallerRejectsInvalidSource(t *testing.T) {
	for _, release := range []string{"ID=ubuntu\nVERSION_CODENAME=other", "ID=unknown\nVERSION_CODENAME=noble"} {
		if _, _, e := tailDistribution(release); e == nil {
			t.Fatal("unknown distribution")
		}
	}
	for _, source := range []string{"", "deb https://other.example noble main"} {
		f := &fakeTailSys{files: map[string]string{"/etc/os-release": "ID=ubuntu\nVERSION_CODENAME=noble", tailKeyFile: "untrusted"}}
		if source != "" {
			f.files[tailList] = source
		}
		err := installTail(f, func(string, string) error { t.Fatal("untrusted write"); return nil }, func(string) {})
		if err == nil || strings.Contains(strings.Join(f.calls, " "), "apt-get") {
			t.Fatal("untrusted package source")
		}
	}
	path := t.TempDir() + "/key"
	if tailCreate(path, "first") != nil || tailCreate(path, "second") == nil {
		t.Fatal("overwrote key")
	}
}

func TestTailscaleWebAccess(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", "")
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	if err := setConfigValues(map[string]string{"web.token": "local-test-only", "remote.enabled": "true", "remote.token": "expired"}); err != nil {
		t.Fatal(err)
	}
	handler := webHandler("127.0.0.1:8765")
	for _, auth := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodPost, "/api/tailscale", strings.NewReader(`{"operation":"install"}`))
		r.RemoteAddr = "127.0.0.1:10001"
		r.Header.Set("X-VG", "1")
		if auth {
			r.Header.Set("X-VG-Token", "local-test-only")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if !auth && w.Code != 401 || auth && !strings.Contains(w.Body.String(), "симуляторе") {
			t.Fatalf("admin boundary %d %s", w.Code, w.Body.String())
		}
	}
	if err := setModuleLifecycle("tailscale", true); err != nil {
		t.Fatal(err)
	}
	if supportMode() != "web-tailnet" || cfg("remote.token", "") != "" || remoteOn() {
		t.Fatal("legacy access remains")
	}
	if err := setModuleLifecycle("tailscale", false); err != nil {
		t.Fatal(err)
	}
	if supportMode() != "" || remoteOn() {
		t.Fatal("legacy credentials returned")
	}
}
