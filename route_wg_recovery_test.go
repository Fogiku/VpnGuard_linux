package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDamagedRoutePolicy(t *testing.T) {
	setup(t)
	rt.Profiles[0].Name = "custom"
	for _, raw := range []string{"{", "null", `{"profiles":[]}`} {
		if err := os.WriteFile(filepath.Join(DataDir, "routes.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := loadRoutes(); err == nil || rt.Profiles[0].Name != "custom" {
			t.Fatal("damaged policy replaced model")
		}
	}
}

func TestWGDisabledPeerReservesAddress(t *testing.T) {
	setup(t)
	a, b := wgMod.Clients()[0], wgMod.Clients()[1]
	if _, err := wgMod.Do("toggle", map[string]string{"row": a.IP}); err != nil {
		t.Fatal(err)
	}
	conf := strings.Replace(wgMod.conf(true), b.IP+"/32", a.IP+"/32", 1)
	if _, err := wgMod.Do("editconf", map[string]string{"text": conf}); err == nil {
		t.Fatal("duplicate saved")
	}
	var saved wgData
	if !loadJSON("wg.json", &saved) || len(saved.Clients) != 2 || saved.Clients[0].IP == saved.Clients[1].IP {
		t.Fatal("previous peers lost")
	}
	saved.Clients[1].Pub = saved.Clients[0].Pub
	if saved.validate() == nil {
		t.Fatal("duplicate public key accepted")
	}
}

func TestRouteRollbackChecksReassignedWGAddress(t *testing.T) {
	sys := transactionSetup(t)
	old := wgMod.Clients()[0]
	rt.Clients[old.IP] = rt.Profiles[0].ID
	rt.Overrides[old.IP] = []Rule{{ID: "first-device-rule", Title: "old device", Preset: "tg", Exit: "direct"}}
	if err := saveJSON("routes.json", rt); err != nil {
		t.Fatal(err)
	}
	if err := Apply("baseline"); err != nil {
		t.Fatal(err)
	}
	if err := setRoutes(defaultRoutes()); err != nil {
		t.Fatal(err)
	}
	pending := pendingRouteView()
	if pending == nil {
		t.Fatal("expected pending change")
	}
	if _, err := wgMod.Do("delete", map[string]string{"row": old.IP}); !errors.Is(err, errRoutePending) {
		t.Fatal("expected pending protection", err)
	}
	if err := confirmRouteChange(pending.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := wgMod.Do("delete", map[string]string{"row": old.IP}); err != nil {
		t.Fatal(err)
	}
	if _, err := wgMod.Do("add", map[string]string{"name": "new device"}); err != nil {
		t.Fatal(err)
	}
	sys.commands = nil
	if err := Rollback(); err == nil {
		t.Fatal("stale rollback accepted")
	}
	if wgMod.find(old.IP).Pub == old.Pub || len(rt.Overrides[old.IP]) != 0 || strings.Contains(strings.Join(sys.commands, "\n"), "nft -f -") {
		t.Fatal("rollback changed policy")
	}
}

type routeAuditWAN struct {
	Sys
	device string
	calls  int
}

func (s *routeAuditWAN) Run(_ time.Duration, _, name string, args ...string) (string, int) {
	s.calls++
	return "1.1.1.1 dev " + s.device, 0
}
func TestAutomaticWANRefresh(t *testing.T) {
	oldSys, oldCfg := S, gatewayConfig.values
	old, until := wanCache.iface, wanCache.until
	defer func() { S, gatewayConfig.values = oldSys, oldCfg; wanCache.iface, wanCache.until = old, until }()
	s := &routeAuditWAN{device: "wan0"}
	S, gatewayConfig.values = s, map[string]string{}
	wanCache.until = time.Time{}
	if wanIface() != "wan0" {
		t.Fatal("initial")
	}
	s.device = "wan1"
	if wanIface() != "wan0" || s.calls != 1 {
		t.Fatal("cache missed")
	}
	wanCache.until = time.Time{}
	if wanIface() != "wan1" || s.calls != 2 {
		t.Fatal("route change missed")
	}
	gatewayConfig.values["net.wan"] = "manual"
	if wanIface() != "manual" || s.calls != 2 {
		t.Fatal("override ignored")
	}
}

type wgCrashAfterRestart struct{ Sys }

func (s wgCrashAfterRestart) Run(d time.Duration, input, name string, args ...string) (string, int) {
	out, code := s.Sys.Run(d, input, name, args...)
	if name == "systemctl" && len(args) > 0 && args[0] == "restart" && code == 0 {
		os.Exit(78)
	}
	return out, code
}
func TestWGSubnetCrashRecovery(t *testing.T) {
	if d := os.Getenv("VG_WG_SUBNET_CHILD"); d != "" {
		DataDir = d
		Sim = true
		S = newSim()
		gatewayConfig.values = map[string]string{}
		rt = defaultRoutes()
		if err := wgMod.ensure(); err != nil {
			t.Fatal(err)
		}
		c, err := wgMod.add("example")
		if err != nil {
			t.Fatal(err)
		}
		rt.Clients[c.IP] = "p1"
		if err := saveJSON("routes.json", rt); err != nil {
			t.Fatal(err)
		}
		S = wgCrashAfterRestart{S}
		t.Fatal(wgMod.Set("wg.subnet", "10.88.9"))
	}
	d := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWGSubnetCrashRecovery$")
	cmd.Env = append(os.Environ(), "VG_WG_SUBNET_CHILD="+d)
	out, err := cmd.CombinedOutput()
	if code, ok := err.(*exec.ExitError); !ok || code.ExitCode() != 78 {
		t.Fatalf("fault not reached: %v %s", err, out)
	}
	oldDir, oldSim, oldSys, oldCfg := DataDir, Sim, S, gatewayConfig.values
	defer func() { DataDir, Sim, S, gatewayConfig.values = oldDir, oldSim, oldSys, oldCfg }()
	DataDir = d
	Sim = true
	S = newSim()
	if err := loadCfg(); err != nil {
		t.Fatal(err)
	}
	if wgMod.subnet() != "10.88.9" {
		t.Fatal("fault did not interrupt a change")
	}
	for i := 0; i < 2; i++ {
		if err := recoverWGOnStartup(); err != nil {
			t.Fatal(err)
		}
	}
	m := &wgServer{}
	if err := m.ensure(); err != nil {
		t.Fatal(err)
	}
	var saved Routes
	conf, _ := S.ReadFile(m.confPath())
	if m.subnet() != "10.253.0" || len(m.d.Clients) != 1 || m.d.Clients[0].IP != "10.253.0.2" || conf != m.conf(false) || !loadJSON("routes.json", &saved) || saved.Clients["10.253.0.2"] != "p1" {
		t.Fatal("inconsistent WG recovery")
	}
	if err := requireNoWGJournal(); err != nil {
		t.Fatal(err)
	}
}
