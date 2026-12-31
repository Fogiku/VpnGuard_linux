package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestDirectDiagnosticsPermissions(t *testing.T) {
	for _, mode := range []string{"ssh", "sealed", "http", "https", "probe", "unsupported"} {
		for _, hours := range []int{1, 6, 24} {
			access, err := directDiagnosticsAccess(mode, "run-diagnostics", hours)
			want := (mode == "ssh" || mode == "sealed") && hours == 1
			if (err == nil) != want || (access.Check != nil) != want || (access.Read != nil) != want {
				t.Fatal(mode, hours)
			}
			read, _ := directDiagnosticsAccess(mode, "read-report", hours)
			if read.Check != nil {
				t.Fatal("elevated read", mode)
			}
		}
	}
	for _, confirm := range []string{"", "run-diagnostics ", "true", "diagnostics"} {
		if _, err := directDiagnosticsAccess("ssh", confirm, 1); err == nil {
			t.Fatal(confirm)
		}
	}
}

func TestSupportCommandsLimitData(t *testing.T) {
	setup(t)
	diagMu.Lock()
	old := diagRes
	diagRes = []CheckRes{{ID: "sys.forward", OK: true, Text: "SECRET", Hint: "SECRET", Report: []string{"SECRET"}}, {ID: "SECRET", OK: false}}
	diagMu.Unlock()
	defer func() { diagMu.Lock(); diagRes = old; diagMu.Unlock() }()
	Log("WARN", "DNS timeout SECRET")
	got := supportIssues(snapshotAgentLog())
	if len(got) == 0 || got[0]["areaHint"] != "dns" || got[0]["symptomHint"] != "timeout" {
		t.Fatal("issue classification")
	}
	for _, name := range []string{"status", "issues", "network", "events", "egress", "resources", "flows", "core", "checks", "telemetry"} {
		data, err := supportRead(t.Context(), name)
		if err != nil {
			t.Fatal(name, err)
		}
		b, err := json.Marshal(data)
		if err != nil || strings.Contains(string(b), "SECRET") || name == "checks" && !strings.Contains(string(b), `"sys.forward":true`) {
			t.Fatal(name, err)
		}
	}
	if _, err := supportRead(t.Context(), "logs"); err == nil {
		t.Fatal("raw logs exposed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, name := range []string{"dns-check", "egress-check", "core-debug", "refresh", "anything"} {
		if _, err := supportCheck(ctx, name); err == nil {
			t.Fatal("ran after cancellation", name)
		}
		if _, err := supportCheck(t.Context(), name); err == nil {
			t.Fatal("ran in simulator", name)
		}
	}
}
