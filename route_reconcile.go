package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var lastFlowChange flowChangeReport

type policyFlowRequest struct {
	Unresolved  map[string][]string `json:"unresolved,omitempty"`
	Prospective string              `json:"prospective,omitempty"`
	fence       [][6]string
	Sources     map[string]string `json:"sources"`
	Local       []string          `json:"local"`
	Baseline    json.RawMessage   `json:"baseline,omitempty"`
}

type flowChangeReport struct {
	Removed int            `json:"removed"`
	Expired int            `json:"expired"`
	Unknown int            `json:"unknown"`
	Rules   map[string]int `json:"rules"`
}

func liveKernel() bool { _, ok := S.(realSys); return ok && !Sim }

func (r policyFlowRequest) run() (string, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	output, warning, code := runJSONCommand(24*time.Second, string(body), "python3", "-I", "-c", flowSnapshotScript, "--reconcile-policy")
	if code != 0 || !json.Valid([]byte(output)) {
		return "", fmt.Errorf("сверка активных соединений: %s", strings.TrimSpace(warning))
	}
	return output, nil
}

func policyFlowScope() (*policyFlowRequest, error) {
	zones, err := configuredIngress()
	if err != nil {
		return nil, err
	}
	request := &policyFlowRequest{Sources: map[string]string{}, Local: []string{}}
	for _, z := range zones {
		for _, p := range z.Sources {
			request.Sources[p] = z.Interface
		}
	}
	if iface := activeWGInterface(); iface != "" {
		for _, c := range wgMod.Clients() {
			if !c.Off {
				request.Sources[c.IP+"/32"] = iface
			}
		}
	}
	if len(request.Sources) == 0 {
		return nil, nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err == nil && p.Addr().Is4() {
			request.Local = append(request.Local, p.Addr().String())
		}
	}
	if len(request.Local) == 0 {
		return nil, fmt.Errorf("не удалось определить IPv4-адреса шлюза")
	}
	return request, nil
}

func capturePolicyFlows(prospective string, unresolved map[string][]string) (*policyFlowRequest, error) {
	request, err := policyFlowScope()
	if err != nil || request == nil {
		return nil, err
	}
	request.Unresolved = unresolved
	request.Prospective = prospective
	output, err := request.run()
	request.Prospective = ""
	if err != nil {
		return nil, err
	}
	var view struct{ Fence [][6]string }
	if err := json.Unmarshal([]byte(output), &view); err != nil {
		return nil, err
	}
	request.fence = view.Fence
	request.Baseline = json.RawMessage(output)
	return request, nil
}

func (r *policyFlowRequest) finish() (flowChangeReport, error) {
	var report flowChangeReport
	if r == nil {
		return report, nil
	}
	output, err := r.run()
	if err != nil {
		return report, err
	}
	err = json.Unmarshal([]byte(output), &report)
	return report, err
}

func (r *policyFlowRequest) protect(script string) string {
	if r == nil || len(r.fence) == 0 {
		return script
	}
	var b strings.Builder
	b.WriteString(script)
	b.WriteString("\nadd chain inet vpnguard transition_guard { type filter hook forward priority -199; policy accept; }\n")
	ids := make([]string, 0, len(r.fence))
	for _, f := range r.fence {
		ids = append(ids, f[5])
	}
	fmt.Fprintf(&b, "add rule inet vpnguard transition_guard ct id != { %s } return\n", strings.Join(ids, ", "))
	for _, f := range r.fence {
		fmt.Fprintf(&b, "add rule inet vpnguard transition_guard ct id %s ct original ip saddr %s ct original ip daddr %s meta l4proto %s ct original proto-src %s ct original proto-dst %s drop\n", f[5], f[0], f[1], f[2], f[3], f[4])
	}
	return b.String()
}

func (r *policyFlowRequest) unprotect() error {
	if r == nil || len(r.fence) == 0 {
		return nil
	}
	out, code := S.Run(10*time.Second, "flush chain inet vpnguard transition_guard\ndelete chain inet vpnguard transition_guard\n", "nft", "-f", "-")
	if code != 0 {
		return fmt.Errorf("завершение смены активных потоков: %s", strings.TrimSpace(out))
	}
	return nil
}
