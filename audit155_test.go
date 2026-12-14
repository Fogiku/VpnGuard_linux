package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"vpnguard/internal/storage"
	"vpnguard/internal/work"
)

func TestHistoryResponseGenerations(t *testing.T) {
	old := DataDir
	DataDir = t.TempDir()
	defer func() { DataDir = old }()
	s := &historyStore{}
	read := func(now int64) historyResponse {
		t.Helper()
		got, err := s.historyResponse(now)
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(map[string]any{"ok": true, "result": s.view(now)})
		if err != nil || !bytes.Equal(got, append(want, '\n')) {
			t.Fatalf("history changed at %d: %s vs %s", now, got, want)
		}
		return got
	}
	read(100)
	s.add(100, map[string]float64{"a": 1})
	first := read(100)
	if &first[0] != &read(104)[0] {
		t.Fatal("cache missed in the same step")
	}
	s.add(101, map[string]float64{"a": 2})
	if bytes.Equal(first, read(101)) {
		t.Fatal("same-step replacement invisible")
	}
	read(105)
	read(3700)
	s.add(90, map[string]float64{"b": 3})
	read(90)
	p := filepath.Join(DataDir, "telemetry.json")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if s.flush(90) == nil {
		t.Fatal("expected write error")
	}
	read(90)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := s.flush(90); err != nil {
		t.Fatal(err)
	}
	read(90)
}

func TestHistoryConcurrentReadersAndSampler(t *testing.T) {
	s := &historyStore{}
	var g sync.WaitGroup
	for range 20 {
		g.Go(func() {
			for i := range 40 {
				data, err := s.historyResponse(10000 + int64(i))
				if err != nil || !json.Valid(data) {
					t.Errorf("invalid history: %v", err)
					return
				}
			}
		})
	}
	for i := range 40 {
		s.add(10000+int64(i), map[string]float64{"wan": float64(i)})
	}
	g.Wait()
	data, err := s.historyResponse(10039)
	if err != nil || !bytes.Contains(data, []byte(",39]")) {
		t.Fatalf("last sample missing: %s", data)
	}
}

func TestCachedHistoryFollowsPanelAccess(t *testing.T) {
	setupImportFiles(t)
	old, oldAddr, oldSim := telemetry, listenAddr, Sim
	defer func() { telemetry, listenAddr, Sim = old, oldAddr, oldSim }()
	Sim = false
	gatewayConfig.values["web.token"] = "local-test-token"
	telemetry = &historyStore{}
	telemetry.add(time.Now().Unix(), map[string]float64{"marker": 5})
	h := webHandler("127.0.0.1:8765")
	for _, tc := range []struct {
		method, token string
		status        int
	}{{"GET", "local-test-token", 200}, {"GET", "", 401}, {"POST", "local-test-token", 405}} {
		r := httptest.NewRequest(tc.method, "/api/history", nil)
		r.Header.Set("X-VG-Token", tc.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || bytes.Contains(w.Body.Bytes(), []byte("marker")) != (tc.status == http.StatusOK) {
			t.Fatalf("method=%s status=%d body=%s", tc.method, w.Code, w.Body.String())
		}
		if w.Code == 200 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("client-side caching enabled")
		}
	}
}

func TestModuleRefreshHandoffAndStop(t *testing.T) {
	old := DataDir
	DataDir = t.TempDir()
	defer func() { DataDir = old }()
	group := work.New()
	s := newModuleScheduler(group)
	m := &refreshTestModule{started: make(chan struct{}), gate: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(m.gate) }) }
	defer func() { group.Stop(); unblock(); group.Wait() }()
	s.request(m, false)
	select {
	case <-m.started:
	case <-time.After(2 * time.Second):
		t.Fatal("no standalone poll")
	}
	for range 50 {
		s.request(m, false)
	}
	slot := s.attach(m)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s.awaitStartup(ctx, m) {
		t.Fatal("ignored cancellation")
	}
	unblock()
	group.Wait()
	if !s.awaitStartup(t.Context(), m) || len(slot) != 1 || m.hits.Load() != 1 {
		t.Fatal("refresh lost or duplicated during handoff")
	}
	s.detach(m)
	group.Stop()
	s.request(m, true)
	if m.hits.Load() != 1 {
		t.Fatal("late tick after shutdown")
	}
}

func TestCancelledPingPreservesResults(t *testing.T) {
	setupImportFiles(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	old := mdzPing{Host: "192.0.2.1", Ms: 17}
	m := &meduza{pings: map[string]mdzPing{"x": old}}
	m.pingAll(ctx, []mdzItem{{ID: "x"}}, "old", "x", 0)
	if m.pings["x"] != old || !m.pingAt.IsZero() {
		t.Fatal("cancelled sample published")
	}
	if _, code := runProbeCommand(ctx, time.Minute, "unused"); code != -1 {
		t.Fatal("command issued after shutdown")
	}
}

func TestConfigurationPublishing(t *testing.T) {
	s, other := newConfigurationStore(), newConfigurationStore()
	s.publish(map[string]string{"key": "old"})
	ready, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.update(func(next map[string]string) error {
			next["key"] = "pending"
			close(ready)
			<-resume
			return os.ErrPermission
		})
	}()
	<-ready
	read := make(chan string, 1)
	go func() { v, _ := s.get("key"); read <- v }()
	select {
	case v := <-read:
		if v != "old" {
			t.Errorf("uncommitted value %q", v)
		}
	case <-time.After(2 * time.Second):
		t.Error("read blocked on persistence")
	}
	close(resume)
	if err := <-done; err != os.ErrPermission || s.snapshot()["key"] != "old" {
		t.Fatalf("failed update: %v", err)
	}
	warning := &storage.DurabilityError{Err: os.ErrPermission}
	err := s.update(func(next map[string]string) error { next["key"] = "installed"; return warning })
	if err != warning || s.snapshot()["key"] != "installed" {
		t.Fatalf("post-rename sync: %v", err)
	}
	if _, ok := other.get("key"); ok {
		t.Fatal("store isolation")
	}
}

func TestProbeShutdownInterruptsRunningCommand(t *testing.T) {
	old := S
	S = realSys{}
	defer func() { S = old }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := filepath.Join(t.TempDir(), "started")
	done := make(chan int, 1)
	go func() {
		_, code := runProbeCommand(ctx, 15*time.Second, "sh", "-c", `: > "$1"; exec sleep 12`, "probe", ready)
		done <- code
	}()
	started := time.Now()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Since(started) > 3*time.Second {
			cancel()
			<-done
			t.Fatal("local command did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatal("cancelled command succeeded")
		}
	case <-time.After(3 * time.Second):
		<-done
		t.Fatal("command did not exit promptly")
	}
}
