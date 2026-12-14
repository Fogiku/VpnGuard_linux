package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type awgActionFailure struct {
	Sys
	calls int
}

func (s *awgActionFailure) Run(time.Duration, string, string, ...string) (string, int) {
	s.calls++
	return "", 5
}
func (s *awgActionFailure) ReadFile(string) (string, error) {
	return "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nEndpoint = example", nil
}
func (s *awgActionFailure) WriteFile(string, string, os.FileMode) error {
	return errors.New("write failed")
}
func TestAWGActionFailures(t *testing.T) {
	fake := &awgActionFailure{}
	old := S
	S = fake
	defer func() { S = old }()
	m := &awg{}
	enabled := cfg("awg.enabled", "true")
	for _, action := range []string{"stop", "restart"} {
		msg, err := m.Do(action, nil)
		if msg != "" || err == nil || !strings.Contains(err.Error(), "5") || cfg("awg.enabled", "true") != enabled {
			t.Fatalf("%s: %q %v", action, msg, err)
		}
	}
	for _, c := range m.Checks() {
		if c.ID == "awg.unit" || c.ID == "awg.table" {
			msg, err := c.Fix()
			if err == nil || msg != "" {
				t.Fatalf("%s: %q %v", c.ID, msg, err)
			}
		}
	}
	if fake.calls != 3 {
		t.Fatalf("expected no restart after failed write, got %d service calls", fake.calls)
	}
}

type awgRepairRecorder struct {
	awgActionFailure
	content string
}

func (s *awgRepairRecorder) WriteFile(_ string, content string, _ os.FileMode) error {
	s.content = content
	return nil
}

func TestAWGDisabledRestartAndRepair(t *testing.T) {
	oldSys, oldCfg := S, gatewayConfig.values
	defer func() { S, gatewayConfig.values = oldSys, oldCfg }()
	fake := &awgRepairRecorder{}
	S, gatewayConfig.values = fake, map[string]string{"awg.enabled": "false"}
	m := &awg{}
	if _, err := m.Do("restart", nil); err == nil {
		t.Fatal("restart accepted for disabled module")
	}
	for _, c := range m.Checks() {
		switch c.ID {
		case "awg.unit":
			if _, err := c.Fix(); err == nil {
				t.Fatal("diagnostic restart accepted for disabled module")
			}
		case "awg.table":
			if _, err := c.Fix(); err != nil || !strings.Contains(fake.content, "Table = off") {
				t.Fatalf("configuration repair: %v", err)
			}
		}
	}
	if fake.calls != 0 {
		t.Fatalf("disabled module issued %d commands", fake.calls)
	}
}
