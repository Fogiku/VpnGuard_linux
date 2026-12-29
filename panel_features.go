package main

import (
	"os"
	"os/exec"
	"sync"
	"time"
)

type panelFeature struct {
	Enabled   bool `json:"enabled"`
	Installed bool `json:"installed"`
}

// Filesystem discovery is only a display hint. The operational toggle and
// every admission check still read the live configuration.
type toolInventory struct {
	mu        sync.Mutex
	expires   time.Time
	installed map[string]bool
}

var panelTools toolInventory

func (t *toolInventory) snapshot(now time.Time, probe func(string) bool) map[string]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.Before(t.expires) {
		return t.installed
	}
	next := map[string]bool{}
	for _, name := range []string{"awg", "awg-quick", "meduzavpn", "wg", "olcrtc", "openvpn", "openconnect", "sstpc", "/opt/zapret2/nfq2/nfqws2"} {
		next[name] = probe(name)
	}
	t.installed = next
	t.expires = now.Add(3 * time.Second)
	return next
}

func panelFeatures() map[string]panelFeature {
	var installed map[string]bool
	if !Sim {
		installed = panelTools.snapshot(time.Now(), func(name string) bool {
			if name[0] == '/' {
				nfq, err := os.Stat(name)
				return err == nil && nfq.Mode().IsRegular() && nfq.Mode().Perm()&0o111 != 0
			}
			_, err := exec.LookPath(name)
			return err == nil
		})
	}
	tool := func(name string) bool { return Sim || installed[name] }
	zapret := panelFeature{cfgBool("zapret.enabled", true), tool("/opt/zapret2/nfq2/nfqws2")}
	awg := panelFeature{cfgBool("awg.enabled", true), tool("awg")}
	features := map[string]panelFeature{
		"zapret": zapret, "strategies": {strategyEnabled() && zapret.Enabled, zapret.Installed}, "ai": zapret,
		"meduza":        {cfgBool("meduza.enabled", true), tool("meduzavpn")},
		"awg":           awg,
		"awg-server":    {awg.Enabled, awg.Installed && tool("awg-quick")},
		"olc":           {cfgBool("modules.olc", false), tool("olcrtc")},
		"olcrtc-server": {cfgBool("modules.olc", false), tool("olcrtc")},
		"dns":           {cfgBool("dns.enabled", true), true},
		"flows":         {cfgBool("flows.enabled", false), true},
		"remote":        {remoteOn() || supportRunning(), true}, "remote-api": {remoteOn() || supportRunning(), true},
		"whitelist-bypass": {cfgBool("modules.telemost", true), true},
		"wg":               {wgEnabled(), tool("wg")}, "wg-client": {familyEnabled("wg-client"), tool("wg")},
		"openvpn": {true, tool("openvpn")}, "openconnect": {true, tool("openconnect")}, "sstp": {true, tool("sstpc")},
	}
	for _, family := range adapterFamilies {
		f, ok := features[family.page]
		if !ok {
			f.Installed = true
		}
		f.Enabled = familyEnabled(family.page)
		features[family.page] = f
	}
	return features
}
