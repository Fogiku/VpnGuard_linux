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
			if json.Unmarshal(rec.Body.Bytes(), &v) != nil || !v.OK || !v.Result.Simulation || v.Result.Inventory != nil || v.Result.RoutingIPv4 != nil || v.Result.Version != Version || rec.Header().Get("Cache-Control") != "no-store" {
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
	if out.Simulation || out.RoutingIPv4 == nil || out.Inventory["cpu"] == nil || out.Inventory["network"] == nil || out.Inventory["runningMatches1_9_173"] != nil {
		t.Fatal("invalid report fields")
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), DataDir) {
		t.Fatal("local path in report")
	}
}

func TestCoreRouteInventory(t *testing.T) {
	entries := append(legacyRouteResources(), routeResource{"private", 0x22, 0xffffffff, "103", 1103})
	rules := "0: from all lookup 255\n1103: from all fwmark 0x22 lookup 103\n" +
		"1201: from all fwmark 0x40000000/0x40000000 lookup 254\n" +
		"1200: from all fwmark 0x13 lookup 254\n1200: from all fwmark 0x14 lookup main\n" +
		"1103: from 192.0.2.1 fwmark 0x22 lookup 103\n1199: from all fwmark 0x10/0xf0 lookup 555"
	routes := "default dev private table 103\n192.0.2.1 dev private table 103\n"
	out := summarizeCoreRoutes(entries, true, &rules, &routes)
	if *out.UnmatchedRules != 3 || *out.OverlappingMarks != 2 || *out.Resources[6].DedicatedRoutes != 2 || out.Resources[2].DedicatedRoutes != nil || out.Resources[4].MatchingRules != nil {
		t.Fatal("incorrect shared table or overlap attribution")
	}
	for _, i := range []int{2, 3, 5, 6} {
		if *out.Resources[i].MatchingRules != 1 {
			t.Fatalf("incorrect match %d", i)
		}
	}
	b, err := json.Marshal(out)
	if err != nil || strings.Contains(string(b), "private") || strings.Contains(string(b), "192.0.2.1") || entries[6].Owner != "private" {
		t.Fatal("private data or registry mutation")
	}
	partial := summarizeCoreRoutes(entries, false, nil, nil)
	if partial.Source != "fallback" || partial.UnmatchedRules != nil || partial.Resources[0].DedicatedRoutes != nil || partial.Resources[1].MatchingRules != nil {
		t.Fatal("missing readings reported as zero")
	}
	entries[0].Owner = "private"
	if summarizeCoreRoutes(entries, true, &rules, &routes) != nil {
		t.Fatal("invalid registry accepted")
	}
}
