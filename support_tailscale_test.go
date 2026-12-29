package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"vpnguard/internal/support"
)

func TestTailscaleModule(t *testing.T) {
	setup(t)
	f := newSupportFixture(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", "off")
	if tailscaleEnabled() || setModuleLifecycle("tailscale", true) == nil {
		t.Fatal("service denial ignored")
	}
	t.Setenv("VPNGUARD_SUPPORT_DIR", f.dir)
	if err := setModuleLifecycle("tailscale", true); err != nil {
		t.Fatal(err)
	}
	if !tailscaleEnabled() || supportRunning() || remoteOn() {
		t.Fatal("unexpected automatic access")
	}
	if _, err := remMod.Do("support", nil); !errors.Is(err, support.ErrTailConfig) {
		t.Fatalf("used LAN as fallback: %v", err)
	}
	f.closed(t)
	if err := setModuleLifecycle("tailscale", false); err != nil {
		t.Fatal(err)
	}
	if _, err := remMod.Do("support", nil); err != nil {
		t.Fatal(err)
	}
	defer remMod.Do("disable", nil)
	if err := setModuleLifecycle("tailscale", true); err == nil || !supportRunning() {
		t.Fatal("changed live transport")
	}
	if _, err := remMod.Do("disable", nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "https.addr"), []byte("tailscale:38473"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := remMod.Do("support", nil); !errors.Is(err, support.ErrTailConfig) {
		t.Fatalf("used disabled module: %v", err)
	}
	f.closed(t)
}
