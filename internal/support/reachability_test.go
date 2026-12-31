package support

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeOnly(t *testing.T) {
	t.Run("custom", func(t *testing.T) {
		checkProbe(t, DirectOptions{Mode: "probe", Port: 49125}, "0.0.0.0:49125", 49125, "")
	})
	t.Run("legacy", func(t *testing.T) {
		checkProbe(t, DirectOptions{Mode: "probe", Bind: "192.168.11.6", External: "203.0.113.8"}, "192.168.11.6:38473", 38473, "http://203.0.113.8:38473/")
	})
}

func checkProbe(t *testing.T, o DirectOptions, wantBind string, wantPort int, wantURL string) {
	var checks atomic.Int32
	interfaces := func() map[netip.Addr]int {
		if o.Bind == "" {
			t.Error("unexpected interface lookup")
			return nil
		}
		return map[netip.Addr]int{netip.MustParseAddr(o.Bind): 4}
	}
	listen := func(network, address string) (net.Listener, error) {
		if network != "tcp4" || address != wantBind {
			t.Fatal("unexpected listener", address)
		}
		return net.Listen(network, "127.0.0.1:0")
	}
	for _, bad := range []DirectOptions{{Hours: 1}, {Digest: strings.Repeat("12", 32)}, {Operator: "key"}} {
		bad.Mode, bad.External, bad.Bind, bad.Port = o.Mode, o.External, o.Bind, o.Port
		if s, _, err := startDirect(bad, nil, func(string) {}, interfaces, listen); err == nil {
			s.Close()
			t.Fatal("probe accepted credentials or custom duration")
		}
	}
	s, info, err := startDirect(o, func(context.Context) ([]byte, error) { t.Error("report invoked"); return nil, nil }, func(event string) {
		if event == "HTTP check" {
			checks.Add(1)
		}
	}, interfaces, listen)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr, ssh := s.Endpoints()
	if info.CheckPort != wantPort || s.CheckPort() != wantPort || info.CheckURL != wantURL || s.CheckURL() != info.CheckURL || s.report != nil || ssh != "" || info.ServerKey != "" || s.SSHEnabled() || len(s.digest) > 0 {
		t.Fatal("unexpected access")
	}
	if left := time.Until(info.ExpiresAt); left < 14*time.Minute || left > 15*time.Minute {
		t.Fatal("expiry", left)
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/", 200}, {"HEAD", "/", 200}, {"GET", Path, 404}, {"GET", "/?token=hidden", 404}, {"GET", "/api/state", 404}, {"POST", "/", 404}, {"GET", "/cmd", 404},
	} {
		r, _ := http.NewRequest(tc.method, "http://"+addr+tc.path, nil)
		r.Host = "hidden.example"
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.code || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal(tc, err, resp.StatusCode)
		}
		if tc.code == 200 && tc.method == "GET" {
			if !strings.Contains(string(data), "Шлюз доступен") || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || resp.Header.Get("Content-Security-Policy") == "" {
				t.Fatal("invalid page")
			}
			for _, v := range []string{"hidden.example", "192.168.11.6", "203.0.113.8", "0.0.0.0", "<script", "<form", "/api/", Path} {
				if strings.Contains(string(data), v) {
					t.Fatal("unexpected content", v)
				}
			}
		} else if tc.method == "HEAD" && len(data) != 0 {
			t.Fatal("HEAD returned body")
		}
	}
	if checks.Load() != 2 {
		t.Fatal("audit", checks.Load())
	}
	s.Close()
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("still listening")
	}
}

func TestNoCheckOutsideSession(t *testing.T) {
	for _, mode := range []string{"probe", "sealed", "http", "https", ""} {
		s := &Session{until: time.Now().Add(-time.Minute), direct: &directAccess{mode: mode}}
		r := httptest.NewRequest("GET", "/", nil)
		w := httptest.NewRecorder()
		s.serveHTTP(w, r)
		if w.Code != 404 {
			t.Fatal(mode, w.Code)
		}
	}
}

func TestProbePortScope(t *testing.T) {
	listen := func(string, string) (net.Listener, error) { t.Fatal("unexpected listener"); return nil, nil }
	report := func(context.Context) ([]byte, error) { return nil, nil }
	for _, o := range []DirectOptions{
		{Mode: "probe"}, {Mode: "probe", Port: -1}, {Mode: "probe", Port: 1023}, {Mode: "probe", Port: 65536},
		{Mode: "probe", Port: 38473, Bind: "192.168.1.1", External: "203.0.113.8"},
		{Mode: "http", Port: 38473, Hours: 1, Digest: strings.Repeat("12", 32)},
	} {
		if _, _, err := startDirect(o, report, func(string) {}, nil, listen); err != ErrConfig {
			t.Fatal(o, err)
		}
	}
}
