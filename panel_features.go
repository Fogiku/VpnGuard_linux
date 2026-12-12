package main

import (
	"os"
	"os/exec"
)

type panelFeature struct {
	Enabled   bool `json:"enabled"`
	Installed bool `json:"installed"`
}

func panelFeatures() map[string]panelFeature {
	tool := func(name string) bool {
		_, err := exec.LookPath(name)
		return Sim || err == nil
	}
	nfq, err := os.Stat("/opt/zapret2/nfq2/nfqws2")
	zapret := panelFeature{cfgBool("zapret.enabled", true), Sim || err == nil && nfq.Mode().IsRegular() && nfq.Mode().Perm()&0o111 != 0}
	awg := panelFeature{cfgBool("awg.enabled", true), tool("awg")}
	features := map[string]panelFeature{
		"zapret": zapret, "strategies": zapret, "ai": zapret,
		"meduza":        {cfgBool("meduza.enabled", true), tool("meduzavpn")},
		"awg":           awg,
		"awg-server":    {awg.Enabled, awg.Installed && tool("awg-quick")},
		"olc":           {cfgBool("modules.olc", false), tool("olcrtc")},
		"olcrtc-server": {cfgBool("modules.olc", false), tool("olcrtc")},
		"dns":           {cfgBool("dns.enabled", true), true},
		"flows":         {cfgBool("flows.enabled", false), true},
		"remote":        {remoteOn(), true}, "remote-api": {remoteOn(), true},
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
