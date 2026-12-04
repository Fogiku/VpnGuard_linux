package main

import (
	"os"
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
