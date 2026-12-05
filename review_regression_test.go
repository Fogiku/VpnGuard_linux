package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReleaseBlocksWGAndRouteChanges(t *testing.T) {
	setup(t)
	if err := saveJSON("release-pending.json", map[string]string{"job": "pending"}); err != nil {
		t.Fatal(err)
	}
	original := wgMod.subnet()
	if err := wgMod.Set("wg.subnet", "10.88.2"); err == nil || wgMod.subnet() != original {
		t.Fatal("WG setting changed during update")
	}
	if err := setRoutes(defaultRoutes()); err == nil {
		t.Fatal("route edit accepted")
	}
	if err := mod("inet").Set("net.wan", "testwan"); err == nil {
		t.Fatal("configuration edit accepted")
	}
	if err := os.Remove(filepath.Join(DataDir, "release-pending.json")); err != nil {
		t.Fatal(err)
	}
	if err := mod("inet").Set("net.wan", "testwan"); err != nil {
		t.Fatal(err)
	}
}
func TestPageStateAndExplicitExport(t *testing.T) {
	setup(t)
	peer := wgMod.d.Clients[0]
	export, err := wgMod.exportClient(peer.IP)
	if err != nil || !strings.Contains(export.Text, peer.Priv) || export.Img == "" {
		t.Fatal("missing explicit export")
	}
	for _, page := range []string{"home", "wg", "diag", ""} {
		state := buildPageState(page, 0, "")
		data, err := json.Marshal(state)
		if err != nil || bytes.Contains(data, []byte(peer.Priv)) || bytes.Contains(data, []byte(export.Img)) {
			t.Fatal("invalid state or export present", page)
		}
		if page == "home" {
			if state["releases"] != nil || state["development"] != nil || len(data) > 48*1024 {
				t.Fatalf("home payload grew to %d bytes", len(data))
			}
			for _, m := range state["modules"].([]map[string]any) {
				if len(m["tables"].([]Table)) > 0 {
					t.Fatal("home loaded tables", m["id"])
				}
			}
		}
	}
}
func TestFlowTablePagesUseObservationRegistry(t *testing.T) {
	setup(t)
	m := &flowModule{resources: []routeResource{{Owner: "extra", Mark: 0x20}}}
	for i := 0; i < 80; i++ {
		m.rows = append(m.rows, flowRow{Source: "10.0.0.1", Mark: 0x20 << 16})
	}
	m.rows = append(m.rows, flowRow{Source: "10.0.0.2", Mark: 0x20 << 16})
	table := m.pageTables(64, 64, "")[0]
	if table.Page.Total != 81 || len(table.Rows) != 17 || table.Rows[0][9] != "extra" {
		t.Fatal("incorrect page or output")
	}
	table = m.pageTables(64, 64, "10.0.0.2")[0]
	if table.Page.Total != 1 || table.Page.Offset != 0 || len(table.Page.Clients) != 2 || table.Rows[0][0] != "80" {
		t.Fatal("client filter must precede pagination")
	}
}
func TestRouteReadDuringSlowDNS(t *testing.T) {
	setup(t)
	old := routingDNS
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	routingDNS = newDNSEngine(func([]byte) ([]byte, error) {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		return nil, errors.New("synthetic DNS failure")
	})
	defer func() { close(release); <-done; routingDNS = old }()
	rt.Profiles[0].Rules = []Rule{{ID: "r", Match: "example.org", Exit: "direct"}, {ID: "f", Last: true, Exit: "direct"}}
	go func() { defer close(done); compileRoutes(routeRegistry{active: legacyRouteResources()}) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no DNS query")
	}
	if !rtMu.TryLock() {
		t.Fatal("DNS query held route mutex")
	}
	rtMu.Unlock()
}
func TestInvalidAssignedProfile(t *testing.T) {
	setup(t)
	r := defaultRoutes()
	r.Clients["10.0.0.2"] = "missing"
	if err := validateRoutes(&r); err == nil {
		t.Fatal("dangling profile accepted")
	}
}

func TestJSONCommandSeparatesWarnings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell and head")
	}
	out, diagnostic, code := runSystemCommand(5*time.Second, "", "sh", []string{"-c", `printf '{}'; head -c 8192 /dev/zero >&2`}, true)
	if code != 0 || out != "{}" || len(diagnostic) != 4096 {
		t.Fatalf("exit %d, stdout %q, diagnostic size %d", code, out, len(diagnostic))
	}
}
func BenchmarkPageState(b *testing.B) {
	setup(b)
	for _, page := range []string{"home", "wg", ""} {
		name := page
		if name == "" {
			name = "legacy"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			var data []byte
			for i := 0; i < b.N; i++ {
				var err error
				data, err = json.Marshal(buildPageState(page, 0, ""))
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(data)), "response-B")
		})
	}
}
