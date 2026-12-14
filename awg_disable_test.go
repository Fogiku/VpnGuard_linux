package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAWGDisableSetting(t *testing.T) {
	oldSys, oldDir, oldMap := S, DataDir, gatewayConfig.values
	defer func() { S, DataDir, gatewayConfig.values = oldSys, oldDir, oldMap }()
	gatewayConfig.values = map[string]string{"awg.enabled": "true"}
	DataDir = t.TempDir()
	fake := &awgManualFailure{}
	S = fake
	m := &awg{fails: 3}
	unit := m.unit()
	// A directory at the destination makes the atomic config-file rename fail.
	bad := filepath.Join(DataDir, "config.json")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.Set("awg.enabled", "false"); err == nil || !cfgBool("awg.enabled", true) || strings.Join(fake.calls, ",") != "stop "+unit+",start "+unit {
		t.Fatalf("failed persistence: %v %v", err, fake.calls)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	fake.calls = nil
	if err := m.Set("awg.enabled", "false"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set("awg.enabled", "false"); err != nil {
		t.Fatal(err)
	}
	if cfgBool("awg.enabled", true) || strings.Join(fake.calls, ",") != "stop "+unit || m.Status().Level != -1 || m.fails != 0 {
		t.Fatal("disable state or repeated stop", fake.calls)
	}
}
