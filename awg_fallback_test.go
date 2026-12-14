package main

import (
	"strings"
	"testing"
	"time"
)

type fallbackSpy struct {
	Sys
	actions    []string
	fail, busy bool
}

func (s *fallbackSpy) Run(d time.Duration, in, name string, args ...string) (string, int) {
	if name == "systemctl" && args[0] != "is-active" {
		s.actions = append(s.actions, strings.Join(args, " "))
	}
	if name == "curl" {
		s.actions = append(s.actions, "probe")
		if s.fail {
			return "", 28
		}
		if s.busy {
			gatewayConfig.values["awg.autoSwitch"] = "false"
		}
	}
	return s.Sys.Run(d, in, name, args...)
}
func TestAWGFallback(t *testing.T) {
	for _, tc := range []struct {
		fail, busy bool
		want       string
	}{
		{false, false, "start awg-quick@awg-fi,probe,stop awg-quick@awg0"},
		{true, false, "start awg-quick@awg-fi,probe,probe,stop awg-quick@awg-fi"},
		{false, true, "start awg-quick@awg-fi,probe,stop awg-quick@awg-fi"},
	} {
		sim := setup(t)
		spy := &fallbackSpy{Sys: sim, fail: tc.fail, busy: tc.busy}
		S = spy
		m := &awg{}
		err := m.tryFallback("awg0")
		S = sim
		if (err != nil) != (tc.fail || tc.busy) || strings.Join(spy.actions, ",") != tc.want || (m.name() == "awg0") != (err != nil) || !active(m.unit()) {
			t.Fatal(tc, err, spy.actions, m.name())
		}
	}
}
