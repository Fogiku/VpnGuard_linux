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
