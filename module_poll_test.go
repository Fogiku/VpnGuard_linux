package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

type shutdownPollModule struct {
	base
	tick    func()
	waiting chan struct{}
}

func (*shutdownPollModule) ID() string    { return "test-module-poll" }
func (*shutdownPollModule) Name() string  { return "test module poll" }
func (*shutdownPollModule) Color() string { return "" }
func (m *shutdownPollModule) Tick()       { m.tick() }
func (m *shutdownPollModule) Period() time.Duration {
	close(m.waiting)
	return time.Hour
}

func TestStopModulesBeforeInitialChecksComplete(t *testing.T) {
	originalMods, originalData, originalStarting := Mods, DataDir, routesStarting.Load()
	DataDir = t.TempDir()
	routesStarting.Store(true)
	sleeping := &shutdownPollModule{tick: func() {}, waiting: make(chan struct{})}
	started, release := make(chan struct{}), make(chan struct{})
	failing := &shutdownPollModule{tick: func() {
		close(started)
		<-release
		panic("failed initial check")
	}, waiting: make(chan struct{})}
	Mods = []Module{sleeping, failing}
	ctx, cancel := context.WithCancel(context.Background())
	done := startModules(ctx)
	var unblock sync.Once
	t.Cleanup(func() {
		cancel()
		unblock.Do(func() { close(release) })
		<-done
		Mods, DataDir = originalMods, originalData
		routesStarting.Store(originalStarting)
	})
	deadline := time.After(2 * time.Second)
	for _, ready := range []<-chan struct{}{sleeping.waiting, started} {
		select {
		case <-ready:
		case <-deadline:
			t.Fatal("module polls did not start")
		}
	}

	cancel()
	select {
	case <-done:
		t.Fatal("stopped before the active poll returned")
	default:
	}
	unblock.Do(func() { close(release) })
	select {
	case <-done:
	case <-deadline:
		t.Fatal("polls did not stop after cancellation")
	}
	if !routesStarting.Load() {
		t.Fatal("enabled route changes after an unsuccessful initial poll")
	}
}
