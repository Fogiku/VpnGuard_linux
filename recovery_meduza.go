package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
	mdzcli "vpnguard/internal/provider/meduza"
)

func (m *meduza) RecoveryStrategyIdentity() string {
	m.mu.Lock()
	protocol, service, endpoint := m.curProto, mdzcli.Field(m.st, "service"), mdzcli.Field(m.st, "endpoint")
	m.mu.Unlock()
	if protocol == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(protocol+"\x00"+service+"\x00"+endpoint)))
}

func (m *meduza) RecoveryStrategies() []RecoveryStrategy {
	var rows []RecoveryStrategy
	for _, p := range m.currentView().protos {
		if egressIDPattern.MatchString(p.ID) {
			rows = append(rows, meduzaRecoveryStrategy(p.ID, p.Name))
		}
	}
	return rows
}

func meduzaRecoveryStrategy(protocol, title string) RecoveryStrategy {
	return RecoveryStrategy{"protocol:" + protocol, title, "maintenance"}
}

func (m *meduza) TrialRecovery(ctx context.Context, req RecoveryTrialRequest) (result RecoveryTrialResult, err error) {
	candidate, ok := strings.CutPrefix(req.Strategy, "protocol:")
	if !ok || !egressIDPattern.MatchString(candidate) {
		return result, errors.New("выберите протокол из каталога MeduzaVPN")
	}
	if Sim {
		return RecoveryTrialResult{Detail: "Испытание протокола доступно на работающем шлюзе Linux"}, nil
	}
	if routesStarting.Load() || !applyMu.TryLock() {
		return result, errors.New("сетевые правила ещё применяются")
	}
	defer applyMu.Unlock()

	err = routeOperation("испытание протокола MeduzaVPN", false, false, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rtMu.Lock()
		model := rt
		rtMu.Unlock()
		now := time.Now()
		controller := adaptiveController{global: model.Global, geo: geoApproved(model.Global, now),
			available: make(egressSnapshot), interfaces: make(map[string]string), now: now}
		for _, p := range egressProviders() {
			if exit := p.Exit(); exit != nil {
				controller.available[p.ID()] = egressStatus{name: p.Name(), up: p.Ready() && !model.Policy[p.ID()].Disabled}
				controller.interfaces[p.ID()] = exit.Iface
			}
		}
		if err := validateLifecycleExclusion(model, m.ID(), controller); err != nil {
			return err
		}
		if !cfgBool("meduza.enabled", true) || !m.tk.TryLock() {
			return errors.New("MeduzaVPN выключен или занят")
		}
		defer m.finishOperation()
		selected := false
		for _, p := range m.protos {
			selected = selected || p.ID == candidate
		}
		if !selected || m.updating || !m.readStatus() || !m.signed || !m.conn || !egressIDPattern.MatchString(m.curProto) {
			return errors.New("нужны активная сессия MeduzaVPN и протокол из актуального каталога")
		}
		m.readDaemonCfg()
		if m.daemonVal("kill_switch") != "false" {
			return errors.New("для испытания отключите глобальный kill switch службы MeduzaVPN")
		}
		original := m.curProto
		if candidate == original {
			return errors.New("выберите протокол, отличный от текущего")
		}
		result, err = m.measureRecoveryProtocol(ctx, candidate, original)
		return err
	})
	return result, err
}

func (m *meduza) measureRecoveryProtocol(ctx context.Context, candidate, original string) (RecoveryTrialResult, error) {
	m.busy("испытание протокола " + candidate)
	defer m.busy("")
	_, disconnected := m.cli("disconnect")
	result := RecoveryTrialResult{Outcome: "failed", Detail: "Протокол не подтвердил передачу трафика"}
	connect := func(protocol string) bool {
		return m.connect(protocol) && m.readStatus() && m.conn && m.curProto == protocol && m.ok()
	}
	if disconnected == 0 && ctx.Err() == nil && connect(candidate) {
		result = RecoveryTrialResult{Outcome: "passed", Detail: "Трафик прошёл через испытанный протокол"}
	}
	m.cli("disconnect")
	if !connect(original) {
		m.publish(2, false, "Не восстановлено", "MeduzaVPN остался исключён из маршрутизации")
		return result, errors.New("исходный протокол не подтвердил восстановление. MeduzaVPN остаётся исключённым из маршрутизации")
	}
	result.Detail += ". Исходный протокол восстановлен"
	return result, nil
}

// Application endurance checks retain the current service, endpoint and
// protocol. The existing maintenance contract handles protocol replacement.
func (m *meduza) SearchRecoveryApplication(ctx context.Context, req RecoveryApplicationSearchRequest) (RecoveryApplicationSearchResult, error) {
	return measureRecoveryTunnelApplication(ctx, m.ID(), zapretRecoveryTarget(req.Target))
}
