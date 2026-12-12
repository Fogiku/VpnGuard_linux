package main

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

type bootstrapModuleResult struct {
	State   string `json:"state"`
	Message string `json:"message"`
}

type bootstrapReceipt struct {
	Version string                           `json:"version"`
	Arch    string                           `json:"arch"`
	Ubuntu  string                           `json:"ubuntu"`
	State   string                           `json:"state"`
	Modules map[string]bootstrapModuleResult `json:"modules"`
}

func readBootstrapReceipt() (bootstrapReceipt, bool) {
	var receipt bootstrapReceipt
	file, err := os.Open(filepath.Join(DataDir, "bootstrap.json"))
	if err != nil {
		return receipt, false
	}
	defer file.Close()
	if err := json.NewDecoder(io.LimitReader(file, 64<<10)).Decode(&receipt); err != nil {
		return bootstrapReceipt{}, false
	}
	return receipt, receipt.Version != "" && (receipt.State == "ready" || receipt.State == "installing")
}

type setupComponent struct {
	ID        string                `json:"id"`
	Name      string                `json:"name"`
	Page      string                `json:"page"`
	Detected  bool                  `json:"detected"`
	Bootstrap bootstrapModuleResult `json:"bootstrap"`
}

func setupComponents(receipt bootstrapReceipt) []setupComponent {
	specs := []struct{ id, name, page, binary string }{
		{"amneziawg", "AmneziaWG", "awg", "awg"},
		{"meduza", "MeduzaVPN", "meduza", "meduzavpn"},
		{"zapret2", "zapret2", "zapret", "/opt/zapret2/nfq2/nfqws2"},
		{"olcrtc", "olcRTC", "olc", "/usr/local/bin/olcrtc"},
		{"tun2socks", "tun2socks", "olc", "/usr/local/bin/tun2socks"},
		{"telemost", "Whitelist Bypass · Телемост", "whitelist-bypass", "/usr/local/libexec/vpnguard-telemost-creator"},
		{"ndpi", "nDPI", "flows", "ndpiReader"},
		{"ipsec", "strongSwan / IPsec", "add-egress", "ipsec"},
		{"openvpn", "OpenVPN", "add-egress", "openvpn"},
		{"ollama", "Ollama", "ai", "ollama"},
	}
	features := panelFeatures()
	items := make([]setupComponent, 0, len(specs))
	for _, spec := range specs {
		page := spec.page
		switch spec.id {
		case "ipsec":
			page = "external-tun"
		case "openvpn":
			page = "openvpn"
		}
		if feature, ok := features[page]; ok && !feature.Enabled {
			continue
		}
		_, err := exec.LookPath(spec.binary)
		detected := err == nil
		if !detected && spec.id == "ollama" {
			binaries, _ := filepath.Glob("/opt/vpnguard-ollama/*/bin/ollama")
			detected = len(binaries) != 0
		}
		items = append(items, setupComponent{spec.id, spec.name, spec.page, !Sim && detected, receipt.Modules[spec.id]})
	}
	return items
}
