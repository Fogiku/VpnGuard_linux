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

var moduleLifecycleControls = []lifecycleControl{
	{"meduza", "MeduzaVPN", "meduza", "meduza.enabled", "meduzavpnd", true, true},
	{"awg", "AmneziaWG", "awg", "awg.enabled", "", true, true},
	{"zapret", "zapret2", "zapret", "zapret.enabled", zUnit, true, true},
	{"olcrtc", "olcRTC", "inet", "modules.olc", "", false, false},
	{"flows", "Снимки потоков", "flows", "flows.enabled", "", false, false},
	{"dpi", "nDPI", "flows", "flows.dpiEnabled", "", false, false},
	{"ai", "Локальный ИИ VpnGuard", "zapret", "", "vpnguard-ollama.service", false, false},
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

func managedAILoaded(unit string) bool {
	out, code := run("systemctl", "show", "--property=LoadState", "--value", unit)
	return code == 0 && strings.TrimSpace(out) == "loaded"
}

func moduleDesiredReady(id string) bool {
	for _, control := range moduleLifecycleControls {
		if control.id == id && control.routed {
			return cfgBool(control.key, control.defaultEnabled)
		}
	}
	return true
}

func lifecycleOverview() []lifecycleView {
	rtMu.Lock()
	policy := rt.Policy
	rtMu.Unlock()
	rows := make([]lifecycleView, 0, len(moduleLifecycleControls))
	for _, control := range moduleLifecycleControls {
		p := mod(control.module)
		if p == nil {
			continue
		}
		enabled := cfgBool(control.key, control.defaultEnabled)
		state := p.Status().State
		if control.id == "ai" {
			installed := managedAILoaded(control.unit)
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
		used = used || slices.Contains(model.Policy[primary].reserves(), id)
		if used {
			if chosen, _, _ := controller.choose(primary, model.Policy[primary]); chosen == "block" {
				return fmt.Errorf("у действующей политики для %s нет готового резерва", id)
			}
		}
	}
	return nil
}

func setModuleLifecycle(id string, enabled bool) error {
	var control lifecycleControl
	for _, entry := range moduleLifecycleControls {
		if id == entry.id {
			control = entry
			break
		}
	}
	m := mod(control.module)
	if m == nil || control.id == "" {
		return fmt.Errorf("жизненный цикл этого модуля управляется его владельцем")
	}
	if id == "dpi" && enabled && !cfgBool("flows.enabled", false) {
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
	unlock, err := lockRouteFiles()
	if err != nil {
		return err
	}
	defer unlock()
	if err = requireNoRelease(); err != nil {
		return err
	}
	if err = requireNoNetplanChange(); err != nil {
		return err
	}
	if err = requireNoWGJournal(); err != nil {
		return err
	}
	if id == "ai" {
		if !managedAILoaded(control.unit) {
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
	if err := m.Set(control.key, strconv.FormatBool(enabled)); err != nil {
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
