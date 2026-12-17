package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCoreReportPanelBoundary(t *testing.T) {
	prev := Sim
	Sim = true
	t.Cleanup(func() { Sim = prev })
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	t.Setenv("VPNGUARD_LOCAL_AUTH", "")
	const secret = "test-private-token"
	handler := authTestHandler(t, map[string]string{"web.token": secret, "remote.token": "other-token"})
	for _, tc := range []struct {
		method, token, header string
		status                int
	}{
		{"POST", "", "1", 401},
		{"POST", "other-token", "1", 401},
		{"GET", secret, "1", 403},
		{"POST", secret, "", 403},
		{"POST", secret, "1", 200},
	} {
		req := httptest.NewRequest(tc.method, "/api/diag/core-report", strings.NewReader(`{"data":"/tmp/private"}`))
		req.RemoteAddr = "127.0.0.1:4321"
		req.Header.Set("X-VG", tc.header)
		req.Header.Set("X-VG-Token", tc.token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.status || strings.Contains(rec.Body.String(), "private") {
			t.Fatalf("%s: %d %s", tc.method, rec.Code, rec.Body.String())
		}
		if tc.status == 200 {
			var v struct {
				OK     bool
				Result coreReport
			}
			if json.Unmarshal(rec.Body.Bytes(), &v) != nil || !v.OK || !v.Result.Simulation || v.Result.Inventory != nil || v.Result.Version != Version || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected simulator report: %s", rec.Body.String())
			}
		}
	}
}

func TestCoreReportEmbeddedCollector(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("Python 3 unavailable")
	}
	prev, old := Sim, DataDir
	Sim, DataDir = false, t.TempDir()
	t.Cleanup(func() { Sim, DataDir = prev, old })
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := collectCoreReport(cancelled, nil); err == nil {
		t.Fatal("collected after cancellation")
	}
	raw, err := collectCoreReport(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := raw.(coreReport)
	if out.Simulation || out.Inventory["network"] == nil || out.Inventory["runningMatches1_9_173"] != nil {
		t.Fatal("invalid report fields")
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), DataDir) {
		t.Fatal("local path in report")
	}
}
