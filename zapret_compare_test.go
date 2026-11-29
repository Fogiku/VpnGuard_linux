package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type compareTestSys struct {
	Sys
	m       *zapret2
	checks  []string
	running []string
}

func (s *compareTestSys) Run(d time.Duration, in, name string, args ...string) (string, int) {
	var job struct {
		Compare bool
		Args    []string
	}
	if in != "" && json.Unmarshal([]byte(in), &job) == nil && job.Compare {
		profile := strings.Join(job.Args, " ")
		s.checks = append(s.checks, profile)
		s.running = append(s.running, s.m.running)
		best := profile == s.m.strat[2].Args
		r := isolatedResult{Measured: true, Rows: [][]string{{"a"}, {"b"}}, Outcomes: []bool{true, best}}
		b, _ := json.Marshal(r)
		return string(b), 0
	}
	return s.Sys.Run(d, in, name, args...)
}
func TestAutoComparisonKeepsActiveUntilConfirmation(t *testing.T) {
	sim := setup(t)
	m := &zapret2{strat: builtinZapretStrategies()}
	first := m.strat[0].Name
	if err := setConfigValues(map[string]string{"zapret.targets": "a.example,b.example", "zapret.videoCheck": "false", "zapret.reservePool": "false", "zapret.strategy": first, "zapret.recoveryMode": "any"}); err != nil {
		t.Fatal(err)
	}
	if !m.apply(0) {
		t.Fatal(m.startErr)
	}
	spy := &compareTestSys{Sys: sim, m: m}
	S = spy
	if err := m.Set("zapret.strategy", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		m.tk.Lock()
		done := !m.compareBusy && cfg("zapret.compareRequest", "") == ""
		m.tk.Unlock()
		if done {
			break
		}
		time.Sleep(time.Millisecond * 10)
	}
	m.tk.Lock()
	defer m.tk.Unlock()
	if m.running != m.strat[2].Name || m.want() != m.running || len(spy.checks) != len(m.strat)+1 {
		t.Fatal(m.running, spy.checks, m.compareStatus)
	}
	for _, name := range spy.running {
		if name != first {
			t.Fatal("live profile changed during comparison", name)
		}
	}
}
func TestAIFailureWindow(t *testing.T) {
	s := zStrategy{Args: "test"}
	s.Name = "ИИ " + draftHash(s.Args)[:12]
	now := time.Now()
	if s.failureExpired("key", false, now) || s.failureExpired("key", false, now.Add(time.Hour)) || !s.failureExpired("key", false, now.Add(time.Hour+time.Second)) {
		t.Fatal("AI retention")
	}
	if s.failureExpired("key", true, now.Add(2*time.Hour)) || s.failureExpired("key", false, now.Add(3*time.Hour)) {
		t.Fatal("successful check must reset failures")
	}
}
func TestWorkingLabelNeedsRecentFullResult(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	s := zStrategy{Report: &strategyReport{Key: "key", History: [][]string{{now.Format(time.RFC3339), (siteCheck{passed: 2, total: 2}).summary()}}}}
	if !strings.HasPrefix(s.workingLabel("key", 2, now), "Рабочая") || strings.HasPrefix(s.workingLabel("changed", 2, now), "Рабочая") || strings.HasPrefix(s.workingLabel("key", 2, now.Add(24*time.Hour)), "Рабочая") {
		t.Fatal("working label")
	}
}
