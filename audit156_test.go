package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHintExpiryNotifiesOnce(t *testing.T) {
	setup(t)
	old := dpiRoutes.hints
	defer func() { dpiRoutes.hints = old }()
	now := time.Now().Truncate(time.Second)
	k := dpiRouteKey{"10.0.0.2", "192.0.2.1", "tcp", 443}
	h := dpiRouteHint{label: "tls", owner: "peer", expires: now}
	owners := map[string]string{k.source: h.owner}
	dpiRoutes.hints = map[dpiRouteKey]dpiRouteHint{k: h}
	if len(dpiMatches("tls", owners, now.Add(-time.Nanosecond))) != 1 || len(dpiMatches("tls", owners, now)) != 0 {
		t.Fatal("TTL boundary")
	}
	if !updateDPIRouteHints(nil, nil, owners, true, now) || updateDPIRouteHints(nil, nil, owners, true, now) {
		t.Fatal("expiration must schedule exactly one update")
	}
	h.expires = now.Add(time.Minute)
	dpiRoutes.hints[k] = h
	if !updateDPIRouteHints(nil, nil, owners, false, now) || len(dpiRoutes.hints) > 0 {
		t.Fatal("retained incomplete sample")
	}
}

func TestFlowBoundaryWakeAndCancel(t *testing.T) {
	for _, reason := range []string{"frame", "epoch", "stop", "cancel"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Now()
			s := &flowEventSession{last: now, frame: flowEventFrame{Epoch: "before", DrainedAtNs: now.Add(-time.Second).UnixNano()}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan bool, 1)
			go func() { _, ok := s.waitBoundary(ctx, now, "before"); result <- ok }()
			for {
				s.mu.Lock()
				if s.changed != nil {
					break
				}
				s.mu.Unlock()
				if time.Since(now) > time.Second {
					t.Fatal("no subscriber")
				}
				time.Sleep(time.Millisecond)
			}
			s.frame.DrainedAtNs = now.UnixNano()
			switch reason {
			case "epoch":
				s.frame.Epoch = "after"
			case "stop":
				s.failed = true
			case "cancel":
				cancel()
			}
			if reason != "cancel" {
				s.notifyLocked()
			}
			s.mu.Unlock()
			select {
			case ok := <-result:
				if ok != (reason == "frame") {
					t.Fatal(reason, ok)
				}
			case <-time.After(time.Second):
				t.Fatal("missed notification")
			}
		})
	}
}

type awgProbeFailure struct {
	Sys
	fresh, stopped, secondary bool
	restarts, starts          int
}

func (s *awgProbeFailure) Run(d time.Duration, in, name string, args ...string) (string, int) {
	switch name {
	case "systemctl":
		switch args[0] {
		case "is-active":
			if s.stopped {
				return "inactive", 3
			}
			return "active", 0
		case "restart":
			s.restarts++
			return "", 5
		case "start":
			s.starts++
			return "", 5
		}
	case "awg":
		if args[2] == "latest-handshakes" {
			if s.fresh {
				return fmt.Sprintf("peer %d", time.Now().Unix()), 0
			}
			return "peer 0", 0
		}
		return "peer 100 200", 0
	case "curl":
		if s.secondary && args[len(args)-1] == "https://77.88.8.8" {
			return "200 0.1", 0
		}
		return "", 28
	}
	return s.Sys.Run(d, in, name, args...)
}
func TestAWGRecoveryRequiresTransportFailure(t *testing.T) {
	sim := setup(t)
	defer func() { S = sim }()
	spy := &awgProbeFailure{Sys: sim, fresh: true}
	S = spy
	m := &awg{}
	m.Tick()
	m.Tick()
	if spy.restarts != 0 || !m.Status().Up || m.Status().Level != 1 {
		t.Fatal(spy, m.Status())
	}
	spy.fresh, spy.secondary = false, true
	m.Tick()
	m.Tick()
	if !m.Status().Up || spy.restarts != 0 {
		t.Fatal("failed a healthy backup target")
	}
	spy.secondary = false
	gatewayConfig.values["awg.autoSwitch"] = "false"
	gatewayConfig.values["awg.autoRestart"] = "false"
	m.Tick()
	m.Tick()
	if spy.restarts != 0 || m.Status().Up {
		t.Fatal("automatic restart disabled")
	}
	gatewayConfig.values["awg.autoRestart"] = "true"
	m.Tick()
	m.Tick()
	if spy.restarts != 1 || !strings.Contains(m.Status().Why, "код завершения 5") {
		t.Fatal("restart error or cooldown", spy, m.Status())
	}
	spy.stopped = true
	m = &awg{}
	m.Tick()
	m.Tick()
	if spy.starts != 1 || !strings.Contains(m.Status().Why, "код завершения 5") {
		t.Fatal("start error or cooldown", spy, m.Status())
	}
}

func TestRouteGenerationAndQueuePolicy(t *testing.T) {
	setup(t)
	reg, err := resolveRouteRegistry(false)
	if err != nil {
		t.Fatal(err)
	}
	plan := compileRoutes(reg)
	if err := plan.validateInputs(); err != nil {
		t.Fatal(err)
	}
	if strings.Count(plan.nft, "queue num 200 bypass") != 2 {
		t.Fatal("legacy behavior changed")
	}
	gatewayConfig.values[strictQueueKey] = "true"
	strict := compileRoutes(reg)
	if strings.Contains(strict.nft, "queue num 200 bypass") || strings.Count(strict.nft, "queue num 200 comment") != 2 {
		t.Fatal("strict queue omitted")
	}
	if err := setNetworkPolicy(strictQueueKey, "bad"); err == nil {
		t.Fatal("invalid queue setting accepted")
	}
	gatewayConfig.values["awg.active"] = "new-tunnel"
	if !errors.Is(plan.validateInputs(), errStaleRoutePlan) {
		t.Fatal("transport change accepted")
	}
	delete(gatewayConfig.values, "awg.active")
	rt.Profiles[0].Name += "changed"
	if !errors.Is(plan.validateInputs(), errStaleRoutePlan) {
		t.Fatal("policy change accepted")
	}
}

type comparisonSpy struct {
	Sys
	restarts, checks      int
	fail, stale, rollback bool
}

func (s *comparisonSpy) Run(d time.Duration, in, name string, args ...string) (string, int) {
	var job struct{ Compare bool }
	if in != "" && json.Unmarshal([]byte(in), &job) == nil && job.Compare {
		s.checks++
		if s.fail {
			return "", 1
		}
		if s.stale {
			gatewayConfig.values["zapret.recoveryMode"] = "observe"
		}
	}
	if name == "systemctl" && args[0] == "restart" && args[1] == zUnit {
		s.restarts++
		if s.rollback && s.restarts == 1 {
			return "failed", 5
		}
	}
	return s.Sys.Run(d, in, name, args...)
}
func TestIsolatedRecoveryMutatesOnlyConfirmedWinner(t *testing.T) {
	for _, mode := range []string{"winner", "unavailable", "stale", "rollback", "pending", "tie"} {
		t.Run(mode, func(t *testing.T) {
			sim := setup(t)
			defer func() { S = sim }()
			m := &zapret2{strat: builtinZapretStrategies()}
			if !m.adoptRunning(1) {
				t.Fatal("missing initial strategy")
			}
			initial := m.running
			if mode != "tie" {
				sim.SetFault("zapret.dpi", true)
			}
			if mode == "pending" {
				if err := os.WriteFile(filepath.Join(DataDir, routePendingFile), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			spy := &comparisonSpy{Sys: sim, fail: mode == "unavailable", stale: mode == "stale", rollback: mode == "rollback"}
			S = spy
			m.tk.Lock()
			m.startComparison("", nil)
			m.tk.Unlock()
			expected := 0
			if mode == "winner" {
				expected = 1
				initial = m.strat[3].Name
			}
			if mode == "rollback" {
				expected = 2
			}
			if m.running != initial || m.want() != initial || spy.restarts != expected || spy.checks == 0 || expected > 0 && spy.checks != len(m.strat)+1 {
				t.Fatal(mode, spy.restarts, spy.checks, m.running, m.want(), m.compareStatus)
			}
		})
	}
}
