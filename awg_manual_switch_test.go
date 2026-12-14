package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type awgManualFailure struct {
	Sys
	missing bool
	calls   []string
}

func (s *awgManualFailure) ReadFile(string) (string, error) {
	if s.missing {
		return "", os.ErrNotExist
	}
	return "[Interface]", nil
}
func (s *awgManualFailure) Run(_ time.Duration, _, _ string, args ...string) (string, int) {
	cmd := strings.Join(args, " ")
	s.calls = append(s.calls, cmd)
	if cmd == "start awg-quick@candidate" {
		return "", 1
	}
	return "", 0
}

func TestAWGManualSwitchFailure(t *testing.T) {
	old := S
	defer func() { S = old }()
	m := &awg{}
	previous := m.name()
	for _, missing := range []bool{true, false} {
		fake := &awgManualFailure{missing: missing}
		S = fake
		msg, err := m.Do("activate", map[string]string{"row": "candidate"})
		if err == nil || msg != "" || m.name() != previous {
			t.Fatalf("missing=%v: %q, %v", missing, msg, err)
		}
		want := ""
		if !missing {
			want = "stop awg-quick@" + previous + ",start awg-quick@candidate,start awg-quick@" + previous
		}
		if strings.Join(fake.calls, ",") != want {
			t.Fatalf("service sequence: %v", fake.calls)
		}
	}
}

func TestAWGSelectionWriteFailure(t *testing.T) {
	oldSys, oldDir, oldCfg := S, DataDir, gatewayConfig.values
	defer func() { S, DataDir, gatewayConfig.values = oldSys, oldDir, oldCfg }()
	DataDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(DataDir, "config.json"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []string{"true", "false"} {
		gatewayConfig.values = map[string]string{"awg.active": "original", "awg.enabled": enabled}
		fake := &awgManualFailure{}
		S = fake
		m := &awg{}
		err := m.Set("awg.active", "backup")
		want := ""
		if enabled == "true" {
			want = "stop awg-quick@original,start awg-quick@backup,stop awg-quick@backup,start awg-quick@original"
		}
		if err == nil || m.name() != "original" || strings.Join(fake.calls, ",") != want {
			t.Fatalf("enabled=%s: %v %v", enabled, err, fake.calls)
		}
	}
}

func TestAWGProfileActionsRequireSingleName(t *testing.T) {
	m := &awg{}
	for _, action := range []string{"activate", "view", "delete"} {
		for _, row := range []string{"", "../other", "/other", "dir/profile"} {
			if _, err := m.Do(action, map[string]string{"row": row}); err == nil || err.Error() != "некорректное имя конфигурации" {
				t.Errorf("%s(%q): %v", action, row, err)
			}
		}
	}
}
