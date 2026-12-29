package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

type lifecycleControl struct {
	id, title, module, key, unit string
	defaultEnabled, routed       bool
}

type lifecycleProvider interface {
	lifecycleControls() []lifecycleControl
}

func moduleLifecycleControls() []lifecycleControl {
	var result []lifecycleControl
	for _, module := range Mods {
		if provider, ok := module.(lifecycleProvider); ok {
			result = append(result, provider.lifecycleControls()...)
		}
	}
	return result
}

// Configurations created before the WG switch keep their existing ingress.
func wgEnabled() bool { return cfgBool("modules.wg", true) }

func activeWGInterface() string {
	if wgEnabled() {
		return wgMod.iface()
	}
	return ""
}

func moduleOperational(m Module) bool {
	switch m.ID() {
	case "strategies":
		return strategyEnabled()
	case "wg":
		return wgEnabled()
	case "awg", "meduza", "zapret":
		return cfgBool(m.ID()+".enabled", true)
	case "whitelist-bypass":
		return cfgBool("modules.telemost", true)
	}
	if tunnel, ok := m.(*tunnelExit); ok {
		return familyEnabled(adapterFamily(tunnel)) && cfgBool("modules."+m.ID(), true)
	}
	return olcVisible(m)
}

func (m *wgServer) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), m.Name(), m.ID(), "modules.wg", "", true, false}}
}
func (m *wbServer) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), m.Name(), m.ID(), "modules.telemost", "", true, false}}
}
func (m *tunnelExit) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), m.Name(), m.ID(), "modules." + m.ID(), "", true, true}}
}

func (m *meduza) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), m.Name(), m.ID(), "meduza.enabled", "", true, true}}
}

func (m *awg) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), m.Name(), m.ID(), "awg.enabled", "", true, true}}
}

func (m *zapret2) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), m.Name(), m.ID(), "zapret.enabled", "", true, true},
		{"ai", "Локальный ИИ VpnGuard", m.ID(), "", "vpnguard-ollama.service", false, false}}
}

// Adapter families whose instances are provided by the host. Their profiles remain
// registered for validation even when measurement and routing are disabled.
type adapterFamilySpec struct {
	page, title string
	fields      []string
}

var adapterFamilies = []adapterFamilySpec{
	{"wg-client", "Исходящий WireGuard", []string{"vpn.extraWireGuard", coldWireGuardKey}},
	{"openvpn", "OpenVPN", []string{"vpn.externalOpenVPN"}},
	{"openconnect", "OpenConnect", []string{"vpn.externalOpenConnect"}},
	{"sstp", "SSTP", []string{"vpn.externalSSTP"}},
	{"external-tun", "Внешние TUN и IPsec", []string{"vpn.externalTUN", "vpn.externalXFRM", "vpn.externalVTI"}},
}

func adapterFamily(m *tunnelExit) string {
	switch {
	case m.olcRTC:
		return "olc"
	case m.transport == "awg":
		return "awg"
	case m.transport == "openvpn" || m.transport == "openconnect" || m.transport == "sstp":
		return m.transport
	case m.externalTUN || m.transport != "":
		return "external-tun"
	default:
		return "wg-client"
	}
}

func familyEnabled(page string) bool {
	switch page {
	case "awg":
		return cfgBool("awg.enabled", true)
	case "olc":
		return cfgBool("modules.olc", false)
	default:
		return cfgBool("modules."+page, true)
	}
}

func (m *inet) lifecycleControls() []lifecycleControl {
	rows := make([]lifecycleControl, 0, len(adapterFamilies)+1)
	for _, f := range adapterFamilies {
		rows = append(rows, lifecycleControl{f.page, f.title, m.ID(), "modules." + f.page, "", true, false})
	}
	return append(rows, []lifecycleControl{{"olcrtc", "olcRTC", m.ID(), "modules.olc", "", false, false}}...)
}

func (m *flowModule) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), "Снимки потоков", m.ID(), "flows.enabled", "", false, false},
		{"flow-events", "Жизненный цикл соединений", m.ID(), "flows.eventsEnabled", "", false, false},
		{"dpi", "nDPI", m.ID(), "flows.dpiEnabled", "", false, false}}
}

func (m *dnsModule) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{m.ID(), m.Name(), m.ID(), "dns.enabled", "", true, false}}
}

type lifecycleView struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Enabled   bool   `json:"enabled"`
	Excluded  bool   `json:"excluded"`
	State     string `json:"state"`
	Routed    bool   `json:"routed"`
	Available bool   `json:"available"`
}

func managedUnitLoaded(unit string) bool {
	out, code := run("systemctl", "show", "--property=LoadState", "--value", unit)
	return code == 0 && strings.TrimSpace(out) == "loaded"
}

func stopManagedUnit(unit string) error {
	if out, code := run("systemctl", "stop", unit); code != 0 {
		return fmt.Errorf("ошибка остановки %s: %s", unit, strings.TrimSpace(out))
	}
	if active(unit) {
		return fmt.Errorf("служба %s всё ещё работает", unit)
	}
	return nil
}

func moduleDesiredReady(id string) bool {
	if provider, ok := mod(id).(lifecycleProvider); ok {
		for _, control := range provider.lifecycleControls() {
			if control.id == id && control.routed {
				return cfgBool(control.key, control.defaultEnabled)
			}
		}
	}
	return true
}

func lifecycleOverview() []lifecycleView {
	rtMu.Lock()
	policy := rt.Policy
	rtMu.Unlock()
	controls := moduleLifecycleControls()
	rows := make([]lifecycleView, 0, len(controls)+len(Mods))
	seen := make(map[string]bool)
	for _, control := range controls {
		seen[control.id] = true
		p := mod(control.module)
		if p == nil {
			continue
		}
		if tunnel, ok := p.(*tunnelExit); ok && !familyEnabled(adapterFamily(tunnel)) {
			continue
		}
		enabled := cfgBool(control.key, control.defaultEnabled)
		if control.id == "dpi" || control.id == "flow-events" {
			enabled = enabled && cfgBool("flows.enabled", false)
		}
		state := p.Status().State
		if control.module == "inet" && control.id != "inet" {
			state = "Включён"
		}
		if control.id == "ai" {
			installed := managedUnitLoaded(control.unit)
			state = "Управляемая служба не установлена"
			enabled = installed && active(control.unit)
			if installed {
				state = "Остановлена"
				if enabled {
					state = "Работает"
				}
			}
			rows = append(rows, lifecycleView{ID: control.id, Title: control.title, Enabled: enabled, State: state, Available: installed})
			continue
		}
		if enabled && control.id == "olcrtc" {
			if server := mod("olcrtc-server"); server != nil {
				state = server.Status().State
			}
		}
		if !enabled {
			state = "Отключён"
		}
		rows = append(rows, lifecycleView{control.id, control.title, enabled, policy[control.id].Disabled, state, control.routed, true})
	}
	for _, m := range Mods {
		if seen[m.ID()] || !moduleOperational(m) {
			continue
		}
		exit := m.Exit()
		rows = append(rows, lifecycleView{ID: m.ID(), Title: m.Name(), State: m.Status().State, Enabled: true,
			Excluded: policy[m.ID()].Disabled, Routed: exit != nil && !exit.Block})
	}
	for _, p := range registeredEgress {
		rows = append(rows, lifecycleView{ID: p.ID(), Title: p.Name(), Enabled: true, Excluded: policy[p.ID()].Disabled, Routed: p.Exit() != nil})
	}
	return rows
}

func validateLifecycleExclusion(model Routes, id string, controller adaptiveController) error {
	if !model.Policy[id].Disabled {
		return fmt.Errorf("сначала исключите %s из маршрутизации и подтвердите изменение", id)
	}
	for _, primary := range usedEgressIDs(model) {
		used := primary == id
		if primary == globalEgressID && model.Global != nil {
			used = slices.Contains(model.Global.Order, id)
		}
		used = used || slices.Contains(model.Policy[primary].ReserveIDs(), id)
		if used {
			if chosen, _, _ := controller.choose(primary, model.Policy[primary]); chosen == "block" {
				return fmt.Errorf("у действующей политики для %s нет готового резерва", id)
			}
		}
	}
	return nil
}

func setModuleLifecycle(id string, enabled bool) error {
	if id == "tailscale" {
		return remMod.setTailscale(enabled)
	}
	if id == "strategies" {
		if m := mod(id); m != nil {
			return m.Set(strategyModuleKey, strconv.FormatBool(enabled))
		}
		return errNoModule
	}
	if id != "wg" {
		return applyModuleLifecycle(id, enabled)
	}
	wgMod.tk.Lock()
	defer wgMod.tk.Unlock()
	previous := wgEnabled()
	err := switchWGServer(enabled)
	if err != nil && previous != wgEnabled() {
		if rollback := switchWGServer(previous); rollback != nil {
			return fmt.Errorf("%w; восстановление WG-Server: %v", err, rollback)
		}
	}
	return err
}

func switchWGServer(enabled bool) error {
	if err := applyModuleLifecycle("wg", enabled); err != nil {
		return err
	}
	if enabled {
		wgMod.tickLocked()
		if st := wgMod.Status(); !st.Up {
			return fmt.Errorf("WG-Server: %s (%s)", st.State, st.Why)
		}
	}
	dnsMod.Tick()
	return applyRoutes("изменилось состояние WG-Server", false)
}

func applyModuleLifecycle(id string, enabled bool) error {
	var control lifecycleControl
	for _, entry := range moduleLifecycleControls() {
		if id == entry.id {
			control = entry
			break
		}
	}
	m := mod(control.module)
	if m == nil || control.id == "" {
		return fmt.Errorf("жизненный цикл этого модуля управляется его владельцем")
	}
	if (id == "dpi" || id == "flow-events") && enabled && !cfgBool("flows.enabled", false) {
		return fmt.Errorf("сначала включите сбор снимков потоков")
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	if err := requireNoNetplanChange(); err != nil {
		return err
	}
	if !enabled && (control.routed || id == "olcrtc") {
		err := routeOperation("проверка политики перед остановкой модуля", false, false, func() error {
			rtMu.Lock()
			model := rt
			rtMu.Unlock()
			available, interfaces := make(egressSnapshot), make(map[string]string)
			for _, p := range egressProviders() {
				if e := p.Exit(); e != nil {
					available[p.ID()] = egressStatus{name: p.Name(), up: p.Ready() && !model.Policy[p.ID()].Disabled}
					interfaces[p.ID()] = e.Iface
				}
			}
			now := time.Now()
			controller := adaptiveController{global: model.Global, geo: geoApproved(model.Global, now),
				available: available, interfaces: interfaces, now: now}
			if control.routed {
				if err := validateLifecycleExclusion(model, control.id, controller); err != nil {
					return err
				}
			} else {
				for _, provider := range egressProviders() {
					if strings.HasPrefix(provider.ID(), "olcrtc-out-") {
						if err := validateLifecycleExclusion(model, provider.ID(), controller); err != nil {
							return err
						}
						if slices.Contains(usedEgressIDs(model), provider.ID()) {
							return fmt.Errorf("перенесите правила с %s перед отключением olcRTC", provider.ID())
						}
					}
				}
			}
			return applyLocked("исключение выхода перед остановкой модуля")
		})
		if err != nil {
			return err
		}
	}
	unlock, err := beginNetworkChange()
	if err != nil {
		return err
	}
	defer unlock()
	if id == "ai" {
		if !managedUnitLoaded(control.unit) {
			return fmt.Errorf("локальная служба ИИ VpnGuard не установлена")
		}
		action := "disable"
		if enabled {
			action = "enable"
		}
		if out, code := run("systemctl", action, "--now", control.unit); code != 0 {
			return fmt.Errorf("ошибка управления локальным ИИ: %s", strings.TrimSpace(out))
		}
		return nil
	}
	if !enabled {
		for _, candidate := range Mods {
			if tunnel, ok := candidate.(*tunnelExit); ok && adapterFamily(tunnel) == id && moduleOperational(tunnel) {
				return fmt.Errorf("сначала отключите выход %s", tunnel.Name())
			}
		}
	}
	if id == "wg" {
		if hasRoutePending() {
			return errRoutePending
		}
		return changeWGModule(enabled)
	} else if strings.HasPrefix(control.key, "modules.") && id != "olcrtc" {
		if tunnel, ok := m.(*tunnelExit); ok {
			if !familyEnabled(adapterFamily(tunnel)) {
				return fmt.Errorf("сначала включите модуль для выхода %s", tunnel.Name())
			}
			tunnel.tk.Lock()
			defer tunnel.tk.Unlock()
			if !enabled && tunnel.standbyManaged() {
				unit, err := tunnel.managedStandbyUnit()
				if err != nil {
					return err
				}
				if err := stopManagedUnit(unit); err != nil {
					return err
				}
				tunnel.standbyActive.Store(false)
				tunnel.prewarmedAt.Store(0)
				tunnel.failedProbes.Store(0)
			}
			tunnel.setSt(-1, false, "Ожидание проверки", "")
		}
		if id == "whitelist-bypass" && !enabled && (active(wbUnit) || managedUnitLoaded(wbUnit)) {
			if _, err := m.Do("stop", nil); err != nil {
				return err
			}
		}
		if err := setCfg(control.key, strconv.FormatBool(enabled)); err != nil {
			return err
		}
	} else if err := m.Set(control.key, strconv.FormatBool(enabled)); err != nil {
		return err
	}
	if control.unit != "" && !enabled && active(control.unit) {
		if out, code := run("systemctl", "stop", control.unit); code != 0 {
			return fmt.Errorf("ошибка остановки %s: %s", control.unit, strings.TrimSpace(out))
		}
	}
	Decide("INFO", "Модуль %s — enabled=%t", control.title, enabled)
	applySoonWithHistory("изменилось состояние модуля", false)
	return nil
}
