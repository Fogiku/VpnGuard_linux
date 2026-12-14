package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWGReviewDamagedState(t *testing.T) {
	setup(t)
	file := filepath.Join(DataDir, "wg.json")
	before, _ := S.ReadFile(wgMod.confPath())
	for _, raw := range []string{"{", "null", "{}"} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		m := &wgServer{}
		m.Tick()
		if m.Status().Up || !strings.Contains(m.Status().Why, "wg.json") {
			t.Fatal(m.Status())
		}
		if msg, err := m.Do("add", map[string]string{"name": "new"}); err == nil || msg != "" {
			t.Fatal("unreadable state accepted")
		}
		got, err := os.ReadFile(file)
		conf, _ := S.ReadFile(m.confPath())
		if err != nil || string(got) != raw || conf != before {
			t.Fatal("damaged state overwritten")
		}
	}
}

func TestWGReviewEditFailure(t *testing.T) {
	sys := transactionSetup(t)
	oldFile, _ := S.ReadFile(wgMod.confPath())
	peer := wgMod.Clients()[0]
	rt.Clients[peer.IP] = "p1"
	rt.Overrides[peer.IP] = []Rule{{ID: "custom"}}
	for _, operation := range []string{"strip", "sync", "json"} {
		switch operation {
		case "strip":
			sys.fail = "wg-quick strip " + wgMod.iface()
		case "sync":
			sys.fail = "wg syncconf " + wgMod.iface() + " /dev/stdin"
		case "json":
			file := filepath.Join(DataDir, "wg.json")
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(file, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if msg, err := wgMod.Do("delete", map[string]string{"row": peer.IP}); err == nil || msg != "" {
			t.Fatalf("%s reported success", operation)
		}
		got, _ := S.ReadFile(wgMod.confPath())
		var saved Routes
		if got != oldFile || wgMod.find(peer.IP) == nil || rt.Clients[peer.IP] != "p1" || !loadJSON("routes.json", &saved) || len(saved.Overrides[peer.IP]) != 1 {
			t.Fatalf("incomplete rollback after %s", operation)
		}
	}
}

func TestWGReviewReusedAddress(t *testing.T) {
	setup(t)
	ip := wgMod.Clients()[0].IP
	rt.Clients[ip] = "p1"
	rt.Overrides[ip] = []Rule{{ID: "old-device-rule"}}
	if _, err := wgMod.Do("delete", map[string]string{"row": ip}); err != nil {
		t.Fatal(err)
	}
	if _, err := wgMod.Do("add", map[string]string{"name": "replacement"}); err != nil {
		t.Fatal(err)
	}
	var saved Routes
	if wgMod.find(ip) == nil || !loadJSON("routes.json", &saved) {
		t.Fatal("missing replacement or routing state")
	}
	for _, r := range []Routes{rt, saved} {
		if _, ok := r.Clients[ip]; ok || len(r.Overrides[ip]) != 0 {
			t.Fatal("replacement inherited previous device policy")
		}
	}
}

func TestReviewConfigReadFailure(t *testing.T) {
	oldDir, oldCfg := DataDir, gatewayConfig.values
	defer func() { DataDir, gatewayConfig.values = oldDir, oldCfg }()
	DataDir = t.TempDir()
	if err := loadCfg(); err != nil {
		t.Fatal(err)
	}
	if err := setCfg("preserved", "yes"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"{", "null", "[]"} {
		if err := os.WriteFile(filepath.Join(DataDir, "config.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := loadCfg(); err == nil || cfg("preserved", "") != "yes" {
			t.Fatal("invalid configuration accepted")
		}
	}
}

func TestReviewShutdownWaits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	release := make(chan struct{})
	flushed := make(chan struct{})
	done := make(chan error, 1)
	modulesDone := make(chan struct{})
	failure := errors.New("flush")
	go func() {
		done <- shutdownGateway(ctx, func(context.Context) error { return nil }, func() { <-release }, func() error { close(flushed); return failure }, modulesDone)
	}()
	select {
	case <-flushed:
		t.Fatal("flushed while background writers were active")
	case <-done:
		t.Fatal("exited before probe cleanup")
	default:
	}
	close(release)
	select {
	case <-flushed:
		t.Fatal("flushed before module polls stopped")
	case <-done:
		t.Fatal("exited before polling stopped")
	default:
	}
	close(modulesDone)
	if err := <-done; !errors.Is(err, failure) {
		t.Fatalf("flush error: %v", err)
	}
}
