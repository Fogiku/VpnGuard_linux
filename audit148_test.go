package main

import (
	"context"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPanelRejectsMalformedRequestsBeforeAction(t *testing.T) {
	setup(t)
	h := webHandler("127.0.0.1:8765")
	token := webToken()
	valid := `{"module":"wg","key":"wg.keepalive","value":"26"}`
	before := cfg("wg.keepalive", "")
	for _, test := range []struct {
		method, path, data string
		code               int
	}{
		{"POST", "set", "", 400}, {"POST", "set", "null", 400}, {"POST", "set", "[]", 400},
		{"POST", "set", valid + "{}", 400}, {"POST", "set", valid[:len(valid)-1], 400},
		{"POST", "set", valid + strings.Repeat(" ", 1<<20), 413},
		{"POST", "set", `{"module":"wg","key":"wg.keepalive","value":false}`, 400},
		{"POST", "do", `{"module":"wg","action":"add","args":{"name":false}}`, 400},
		{"PUT", "state", "", 405},
	} {
		r := httptest.NewRequest(test.method, "http://127.0.0.1/api/"+test.path, strings.NewReader(test.data))
		r.RemoteAddr = "127.0.0.1:4567"
		r.Header.Set("X-VG", "1")
		r.Header.Set("X-VG-Token", token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != test.code || cfg("wg.keepalive", "") != before {
			t.Fatalf("%s (%d bytes): %d %s", test.path, len(test.data), w.Code, w.Body.String())
		}
	}
}

func TestDNSIndependentAdmission(t *testing.T) {
	b := dnsBudget{capacity: 4, perIP: 2}
	a, c := net.ParseIP("192.168.1.1"), net.ParseIP("192.168.1.2")
	first, second := b.acquire(a), b.acquire(a)
	if !first || !second || b.acquire(a) || !b.acquire(c) {
		t.Fatal("unfair admission")
	}
	b.release(a)
	b.release(a)
	b.release(c)
	if len(b.clients) != 0 || b.active != 0 {
		t.Fatal("leaked peer")
	}
	e := newDNSEngine(func(q []byte) ([]byte, error) {
		return dnsTestResponse(q, dnsTestA("example.test", "198.51.100.1", 30)), nil
	})
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	stop, err := startDNSListener(address, e, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for range 9 {
		conn, err := net.DialTimeout("tcp4", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	until := time.Now().Add(2 * time.Second)
	for {
		e.mu.Lock()
		overloaded := e.droppedTCP > 0
		e.mu.Unlock()
		if overloaded {
			break
		}
		if time.Now().After(until) {
			t.Fatal("TCP budget not enforced")
		}
		time.Sleep(time.Millisecond)
	}
	u, err := net.Dial("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(time.Second))
	q, _ := dnsRequest("example.test")
	if _, err = u.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	message, err := dnsQuestion(buf[:n], true)
	if err != nil || message.RCode != dnsmessage.RCodeSuccess || len(message.Answers) != 1 {
		t.Fatal(message, err)
	}
}

type refreshTestModule struct {
	base
	hits    atomic.Int32
	started chan struct{}
	gate    chan struct{}
}

func (m *refreshTestModule) ID() string            { return "audit-refresh" }
func (m *refreshTestModule) Name() string          { return "refresh" }
func (m *refreshTestModule) Color() string         { return "" }
func (m *refreshTestModule) Period() time.Duration { return time.Hour }
func (m *refreshTestModule) Tick() {
	if m.hits.Add(1) == 1 {
		close(m.started)
		<-m.gate
	}
}

func TestRefreshCoalescesDuringPoll(t *testing.T) {
	old := DataDir
	DataDir = t.TempDir()
	defer func() { DataDir = old }()
	m := &refreshTestModule{started: make(chan struct{}), gate: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slot := make(chan struct{}, 1)
	refreshRequests.Store(m, slot)
	defer refreshRequests.Delete(m)
	done := make(chan struct{})
	go func() { defer close(done); pollModule(ctx, m, nil, slot) }()
	<-m.started
	for range 100 {
		requestRefresh(m)
	}
	close(m.gate)
	deadline := time.Now().Add(time.Second)
	for m.hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if m.hits.Load() != 2 {
		t.Fatal(m.hits.Load())
	}
}

func TestRecoveryExcludesSameProvider(t *testing.T) {
	setup(t)
	var m recoveryManager
	finish, err := m.begin(t.Context(), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if release, err := m.begin(t.Context(), "test"); err == nil {
		release()
		t.Fatal("concurrent recovery")
	}
	finish()
	release, err := m.begin(t.Context(), "test")
	if err != nil {
		t.Fatal(err)
	}
	release()
}
