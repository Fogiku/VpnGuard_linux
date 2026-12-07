package main

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

type recoveryMeduzaSys struct {
	Sys
	protocol string
	commands []string
	broken   string
}

func (s *recoveryMeduzaSys) Run(_ time.Duration, _ string, name string, args ...string) (string, int) {
	switch name {
	case "meduzavpn":
		switch args[0] {
		case "disconnect":
			s.commands = append(s.commands, "disconnect")
			s.protocol = ""
			return "", 0
		case "connect":
			s.protocol = args[len(args)-2]
			s.commands = append(s.commands, s.protocol)
			return "", 0
		case "status":
			return fmt.Sprintf(`{"signed_in":true,"connected":true,"protocol":%q,"interface":"meduza0"}`, s.protocol), 0
		}
	case "curl":
		if s.protocol != "" && s.protocol != s.broken && slices.Contains(args, "meduza0") {
			return "204 0.1", 0
		}
		return "000 0.1", 7
	}
	return "", 1
}

func TestMeduzaRecoveryTrialRestoresOriginal(t *testing.T) {
	setup(t)
	previous := S
	t.Cleanup(func() { S = previous })
	for _, tc := range []struct {
		broken, outcome string
		wantError       bool
	}{
		{"", "passed", false},
		{"candidate", "failed", false},
		{"original", "passed", true},
	} {
		s := &recoveryMeduzaSys{protocol: "original", broken: tc.broken}
		S = s
		m := &meduza{}
		result, err := m.measureRecoveryProtocol(t.Context(), "candidate", "original")
		if result.Outcome != tc.outcome || (err != nil) != tc.wantError ||
			!slices.Equal(s.commands, []string{"disconnect", "candidate", "disconnect", "original"}) {
			t.Fatalf("fault=%q result=%+v restore=%v commands=%v", tc.broken, result, err, s.commands)
		}
	}
}
