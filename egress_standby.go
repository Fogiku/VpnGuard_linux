package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	wireguard "vpnguard/internal/provider/wireguard"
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

type EgressPrewarmProvider interface {
	EgressStandbyProvider
	PrepareStandby(time.Time) error
	PreparedSince() int64
	CoolStandby() error
}

type EgressRecoveryProvider interface {
	EgressStandbyProvider
	RecoveryNeeded() bool
	RecoverStandby() error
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
	if err := wireguard.RejectHooks(conf); err != nil {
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
	return moduleOperational(m) && m.transport == "" && !m.olcRTC && !m.externalTUN && coldWireGuardAllowed(m.iface)
}

func (m *tunnelExit) Standby() egressStandby {
	if m.Ready() {
		return egressStandby{State: "hot"}
	}
	if m.standbyManaged() {
		if m.PreparedSince() != 0 {
			return egressStandby{State: "warm", CanWake: true}
		}
		if m.standbyActive.Load() {
			return egressStandby{State: "warm"}
		}
		return egressStandby{State: "cold", CanWake: true}
	}
	return egressStandby{State: "unavailable"}
}

func (m *tunnelExit) Wake() error {
	return m.startStandby(time.Time{})
}

func (m *tunnelExit) PrepareStandby(now time.Time) error {
	return m.startStandby(now)
}

func (m *tunnelExit) PreparedSince() int64 { return m.prewarmedAt.Load() }

func (m *tunnelExit) managedStandbyUnit() (string, error) {
	if !m.standbyManaged() || !extraIfaceName.MatchString(m.iface) || m.interfaceConflict() {
		return "", errors.New("WireGuard не назначен холодным выходом")
	}
	conf, err := S.ReadFile(filepath.Join("/etc/wireguard", m.iface+".conf"))
	if err != nil {
		return "", err
	}
	if err = verifyColdWireGuard(conf); err != nil {
		return "", err
	}
	return "wg-quick@" + m.iface + ".service", nil
}

func (m *tunnelExit) startStandby(prewarm time.Time) error {
	unit, err := m.managedStandbyUnit()
	if err != nil {
		return err
	}
	state, _ := run("systemctl", "is-active", unit)
	state = strings.TrimSpace(state)
	if state == "active" || state == "activating" {
		if prewarm.IsZero() && m.prewarmedAt.Swap(0) != 0 {
			Emit("exit.changed", m.ID())
		}
		return nil
	}
	if !prewarm.IsZero() && state != "inactive" && state != "failed" {
		return fmt.Errorf("не удалось подтвердить, что %s остановлен", unit)
	}
	previous := m.PreparedSince()
	if !prewarm.IsZero() {
		m.prewarmedAt.Store(prewarm.Unix())
	}
	if _, code := run("systemctl", "start", "--no-block", unit); code != 0 {
		m.prewarmedAt.Store(previous)
		return fmt.Errorf("не удалось поставить запуск %s в очередь (код %d)", unit, code)
	}
	if prewarm.IsZero() {
		m.prewarmedAt.Store(0)
	}
	m.standbyActive.Store(true)
	return nil
}

func (m *tunnelExit) CoolStandby() error {
	if !m.tk.TryLock() {
		return errors.New("ожидается проверка резерва")
	}
	defer m.tk.Unlock()
	if m.PreparedSince() == 0 {
		return nil
	}
	unit, err := m.managedStandbyUnit()
	if err != nil {
		return err
	}
	if _, code := run("systemctl", "stop", "--no-block", unit); code != 0 {
		return fmt.Errorf("не удалось поставить останов %s в очередь (код %d)", unit, code)
	}
	m.setSt(1, false, "Холодный резерв", "")
	m.standbyActive.Store(false)
	m.failedProbes.Store(0)
	m.prewarmedAt.Store(0)
	return nil
}

func (m *tunnelExit) countFailedStandbyProbe() {
	if m.standbyManaged() && m.failedProbes.Load() < 3 {
		m.failedProbes.Add(1)
	}
}

func (m *tunnelExit) RecoveryNeeded() bool {
	return m.standbyManaged() && m.standbyActive.Load() && m.failedProbes.Load() >= 3
}

func (m *tunnelExit) RecoverStandby() error {
	if !m.tk.TryLock() {
		return errors.New("ожидается проверка резерва")
	}
	defer m.tk.Unlock()
	if !m.RecoveryNeeded() {
		return nil
	}
	unit, err := m.managedStandbyUnit()
	if err != nil {
		return err
	}
	if _, code := run("systemctl", "try-restart", "--no-block", unit); code != 0 {
		return fmt.Errorf("не удалось поставить восстановление %s в очередь (код %d)", unit, code)
	}
	m.failedProbes.Store(0)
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

func usedEgressIDs(model Routes) []string {
	used := map[string]bool{}
	for _, p := range model.Profiles {
		for _, rule := range p.Rules {
			if !rule.Disabled {
				used[rule.Exit] = true
			}
		}
	}
	for _, rules := range model.Overrides {
		for _, rule := range rules {
			if !rule.Disabled {
				used[rule.Exit] = true
			}
		}
	}
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func standbyPolicy(model Routes, id string) (string, ExitPolicy) {
	if id == globalEgressID && model.Global != nil && len(model.Global.Order) != 0 {
		return model.Global.Order[0], model.Global.Fallback()
	}
	return id, model.Policy[id]
}

func standbyCandidates(model Routes, providers map[string]EgressProvider) []EgressStandbyProvider {
	ready := func(id string) bool {
		p := providers[id]
		return p != nil && !model.Policy[id].Disabled && p.Ready()
	}
	var out []EgressStandbyProvider
	selected := map[string]bool{}
	for _, configured := range usedEgressIDs(model) {
		id, policy := standbyPolicy(model, configured)
		if providers[id] == nil || ready(id) {
			continue
		}
		reserves := policy.ReserveIDs()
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
	if routesStarting.Load() || !familyEnabled("wg-client") || cfg(coldWireGuardKey, "") == "" || !applyMu.TryLock() {
		return
	}
	defer applyMu.Unlock()
	unlock, err := lockRouteFiles()
	if err != nil {
		return
	}
	defer unlock()
	if hasRoutePending() || requireNoRelease() != nil || requireNoNetplanChange() != nil || requireNoWGJournal() != nil {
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
		if warm, ok := p.(EgressPrewarmProvider); ok && warm.PreparedSince() != 0 {
			if !allow("egress.promote."+p.ID(), 1, 30*time.Second) {
				continue
			}
			if err := p.Wake(); err != nil {
				Log("WARN", "Активация резерва %s: %v", p.ID(), err)
				continue
			}
			return
		}
		if !allow("egress.wake."+p.ID(), 1, 2*time.Minute) {
			continue
		}
		if err := p.Wake(); err != nil {
			Log("WARN", "Подготовка резерва %s: %v", p.ID(), err)
		} else {
			Decide("INFO", "Запрошен запуск резервного выхода %s", p.Name())
		}
		return // One systemd activation in each round.
	}
	maintainEgressStandby(model, providers, time.Now())
}

func startEgressStandby(ctx context.Context) {
	workers.Go(func() {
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
	})
}
