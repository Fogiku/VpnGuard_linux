package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const coldWireGuardKey = "vpn.coldWireGuard"

type egressStandby struct {
	State   string `json:"state"`
	CanWake bool   `json:"canWake"`
}

// EgressStandbyProvider is an optional driver contract for runtime activation
// of an already provisioned outbound adapter. The route selector still uses
// the provider's independently confirmed readiness.
type EgressStandbyProvider interface {
	EgressProvider
	Standby() egressStandby
	Wake() error
}

func parseColdWireGuard(value, configured string) ([]string, error) {
	allowed := map[string]bool{}
	for _, entry := range strings.Split(configured, ",") {
		allowed[strings.TrimSpace(entry)] = true
	}
	var out []string
	seen := map[string]bool{}
	if strings.TrimSpace(value) == "" {
		return out, nil
	}
	for _, entry := range strings.Split(value, ",") {
		name := strings.TrimSpace(entry)
		if !extraIfaceName.MatchString(name) || !allowed[name] || seen[name] {
			return nil, fmt.Errorf("резерв %q должен быть уникальным именем дополнительного WireGuard", name)
		}
		seen[name] = true
		out = append(out, name)
	}
	return out, nil
}

func coldWireGuardAllowed(iface string) bool {
	for _, raw := range strings.Split(cfg(coldWireGuardKey, ""), ",") {
		if strings.TrimSpace(raw) == iface {
			return true
		}
	}
	return false
}

func verifyColdWireGuard(conf string) error {
	if err := rejectWGHooks(conf); err != nil {
		return err
	}
	var tableOff bool
	var inInterface bool
	for _, line := range strings.Split(conf, "\n") {
		code, _, _ := strings.Cut(line, "#")
		line = strings.TrimSpace(code)
		if strings.HasPrefix(line, "[") {
			inInterface = strings.EqualFold(line, "[Interface]")
			continue
		}
		if !inInterface {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "dns", "saveconfig", "fwmark":
			return errors.New("холодный WireGuard не может менять глобальные DNS, метки или собственную конфигурацию")
		case "table":
			if tableOff || strings.TrimSpace(value) != "off" {
				return errors.New("холодному WireGuard нужна одна строка Table = off")
			}
			tableOff = true
		}
	}
	if !tableOff {
		return errors.New("холодному WireGuard нужна строка Table = off")
	}
	return nil
}

func (m *tunnelExit) standbyManaged() bool {
	return !m.olcRTC && !m.externalTUN && coldWireGuardAllowed(m.iface)
}

func (m *tunnelExit) Standby() egressStandby {
	if m.Ready() {
		return egressStandby{State: "hot"}
	}
	if m.standbyManaged() {
		if m.standbyActive.Load() {
			return egressStandby{State: "warm"}
		}
		return egressStandby{State: "cold", CanWake: true}
	}
	return egressStandby{State: "unavailable"}
}

func (m *tunnelExit) Wake() error {
	if !m.standbyManaged() || !extraIfaceName.MatchString(m.iface) || m.interfaceConflict() {
		return errors.New("WireGuard не назначен холодным выходом")
	}
	conf, err := S.ReadFile(filepath.Join("/etc/wireguard", m.iface+".conf"))
	if err != nil {
		return err
	}
	if err = verifyColdWireGuard(conf); err != nil {
		return err
	}
	unit := "wg-quick@" + m.iface + ".service"
	if active(unit) {
		return nil
	}
	if _, code := run("systemctl", "start", "--no-block", unit); code != 0 {
		return fmt.Errorf("не удалось поставить запуск %s в очередь (код %d)", unit, code)
	}
	m.standbyActive.Store(true)
	return nil
}

func egressStandbyState(p EgressProvider, ready bool) egressStandby {
	if driver, ok := p.(EgressStandbyProvider); ok {
		return driver.Standby()
	}
	if ready {
		return egressStandby{State: "hot"}
	}
	return egressStandby{State: "unavailable"}
}

func standbyCandidates(model Routes, providers map[string]EgressProvider) []EgressStandbyProvider {
	used := map[string]bool{}
	for _, p := range model.Profiles {
		for _, rule := range p.Rules {
			used[rule.Exit] = true
		}
	}
	for _, rules := range model.Overrides {
		for _, rule := range rules {
			used[rule.Exit] = true
		}
	}
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ready := func(id string) bool {
		p := providers[id]
		return p != nil && !model.Policy[id].Disabled && p.Ready()
	}
	var out []EgressStandbyProvider
	selected := map[string]bool{}
	for _, id := range ids {
		if providers[id] == nil || ready(id) {
			continue
		}
		reserves := model.Policy[id].reserves()
		hasReadyReserve := false
		for _, reserve := range reserves {
			hasReadyReserve = hasReadyReserve || ready(reserve)
		}
		if hasReadyReserve {
			continue
		}
		for _, reserve := range reserves {
			p, ok := providers[reserve].(EgressStandbyProvider)
			if ok && !model.Policy[reserve].Disabled && p.Standby().CanWake {
				if !selected[reserve] {
					out = append(out, p)
					selected[reserve] = true
				}
			}
		}
	}
	return out
}

func wakeStandby() {
	if routesStarting.Load() || cfg(coldWireGuardKey, "") == "" || !applyMu.TryLock() {
		return
	}
	defer applyMu.Unlock()
	unlock, err := lockRouteFiles()
	if err != nil {
		return
	}
	defer unlock()
	if hasRoutePending() || requireNoRelease() != nil || requireNoWGJournal() != nil {
		return
	}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	providers := map[string]EgressProvider{}
	for _, p := range egressProviders() {
		if e := p.Exit(); e != nil && !e.Block {
			providers[p.ID()] = p
		}
	}
	for _, p := range standbyCandidates(model, providers) {
		if !allow("egress.wake."+p.ID(), 1, 2*time.Minute) {
			continue
		}
		if err := p.Wake(); err != nil {
			Log("WARN", "Подготовка резерва %s: %v", p.ID(), err)
		} else {
			Decide("INFO", "Запрошен запуск резервного выхода %s", p.Name())
		}
		break // One systemd activation in each round.
	}
}

func startEgressStandby(ctx context.Context) {
	go func() {
		timer := time.NewTicker(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if ctx.Err() == nil {
					wakeStandby()
				}
			}
		}
	}()
}
