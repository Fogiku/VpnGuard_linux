package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const zapretApplicationProfileLimit = 4
const zapretApplicationEndpointLimit = 8
const zapretProfileHeader = "--qnum=200 --lua-init=@lua/zapret-lib.lua --lua-init=@lua/zapret-antidpi.lua"

type zapretApplicationProfile struct {
	Target   RecoveryProbeTarget
	Revision string
	Expires  time.Time
	Checked  time.Time
	Failures int
	args     string
	allowed  func() bool
}

func scopedZapretTokens(target RecoveryProbeTarget, args string) (string, error) {
	if target.Address.Port() != 443 || !safeApplicationIPv4(target.Address.Addr()) ||
		!reDomain.MatchString(target.Host) || !eligiblePoolArgs(args) {
		return "", errors.New("стратегия или адрес несовместимы с профилем приложения")
	}
	body, ok := strings.CutPrefix(args, zapretProfileHeader+" ")
	if !ok {
		return "", errors.New("неизвестный заголовок профиля")
	}
	if target.Transport == "quic" {
		if recipe, ok := readRecipe(args); ok {
			body = " --new " + armSection(3, recipe[3])
		}
	}
	tcp, udp, _ := strings.Cut(body, " --new ")
	filter, actions := "tcp", strings.TrimPrefix(tcp, "--filter-tcp=443 ")
	switch target.Transport {
	case "https":
		if !strings.HasPrefix(actions, "--payload=tls_client_hello ") {
			return "", errors.New("не найден TLS-профиль")
		}
	case "quic":
		filter, actions = "udp", strings.TrimPrefix(udp, "--filter-udp=443 ")
		if !strings.HasPrefix(actions, "--payload=quic_initial ") || strings.Contains(actions, " --new ") {
			return "", errors.New("не найден отдельный QUIC-профиль")
		}
	default:
		return "", errors.New("транспорт не поддерживает прикладной профиль zapret2")
	}
	return fmt.Sprintf("--filter-l3=ipv4 --filter-%s=443 --ipset-ip=%s --hostlist-domains=^%s %s",
		filter, target.Address.Addr(), target.Host, actions), nil
}

func zapretGroupKey(target RecoveryProbeTarget, tokens string) string {
	return strings.Replace(tokens, " --ipset-ip="+target.Address.Addr().String(), "", 1)
}

func zapretMechanism(tokens string) string {
	_, payload, _ := strings.Cut(tokens, " --payload=")
	return draftHash(payload)
}

func composeZapretApplicationProfiles(base string, profiles []zapretApplicationProfile) (string, error) {
	if len(profiles) == 0 {
		return base, nil
	}
	body, ok := strings.CutPrefix(base, zapretProfileHeader+" ")
	if !ok || !eligiblePoolArgs(base) || len(profiles) > zapretApplicationEndpointLimit {
		return "", errors.New("базовая стратегия не совместима с профилями приложений")
	}
	type group struct {
		first, address string
		addresses      []string
	}
	var groups []group
	positions := make(map[string]int)
	for i, profile := range profiles {
		scoped, err := scopedZapretTokens(profile.Target, profile.args)
		if err != nil {
			return "", err
		}
		for _, other := range profiles[:i] {
			if sameZapretApplicationScope(profile.Target, other.Target) {
				return "", errors.New("два профиля на одном IPv4, транспорте и имени")
			}
		}
		address := profile.Target.Address.Addr().String()
		key := zapretGroupKey(profile.Target, scoped)
		index, exists := positions[key]
		if !exists {
			if len(groups) == zapretApplicationProfileLimit {
				return "", errors.New("достигнут лимит групп профилей zapret2")
			}
			index = len(groups)
			positions[key] = index
			groups = append(groups, group{first: scoped, address: address})
		}
		groups[index].addresses = append(groups[index].addresses, address)
	}
	parts := []string{zapretProfileHeader}
	for i, entry := range groups {
		slices.Sort(entry.addresses)
		scoped := strings.Replace(entry.first, " --ipset-ip="+entry.address, " --ipset-ip="+strings.Join(entry.addresses, ","), 1)
		if i == 0 {
			parts = append(parts, "--name=vg-app-1", scoped)
		} else {
			parts = append(parts, fmt.Sprintf("--new=vg-app-%d", i+1), scoped)
		}
	}
	return strings.Join(append(parts, "--new=vg-base", body), " "), nil
}

func sameZapretApplicationScope(a, b RecoveryProbeTarget) bool {
	return a.Address == b.Address && a.Transport == b.Transport && a.Host == b.Host
}

func withZapretApplicationProfile(existing []zapretApplicationProfile, profile zapretApplicationProfile) []zapretApplicationProfile {
	next := slices.DeleteFunc(slices.Clone(existing), func(other zapretApplicationProfile) bool {
		return sameZapretApplicationScope(other.Target, profile.Target)
	})
	if len(next) == zapretApplicationEndpointLimit {
		return nil
	}
	return append(next, profile)
}

func (m *zapret2) applyZapretArgs(name, args string) bool {
	clearZapretPathProofs()
	m.running, m.startErr, m.installedArgs = "", "", ""
	m.checkedAt = time.Time{}
	if err := S.WriteFile(zArgs, args+"\n", 0o644); err != nil {
		m.startErr = "Не удалось записать параметры nfqws2"
		return false
	}
	out, code := run("systemctl", "restart", zUnit)
	if code != 0 {
		m.startErr = "Запуск nfqws2: " + firstLine(out)
		return false
	}
	zapretWait(200 * time.Millisecond)
	if !active(zUnit) {
		m.startErr = "nfqws2 завершился при запуске — проверьте журнал службы"
		return false
	}
	m.running, m.installedArgs = name, args
	return true
}

// Called under m.tk. Returning false lets the next tick restore the primary
// strategy if even reloading the last working argument set fails.
func (m *zapret2) installScopedProfiles(base zStrategy, profiles []zapretApplicationProfile) bool {
	args, err := composeZapretApplicationProfiles(base.Args, profiles)
	if err != nil {
		return false
	}
	previous := m.installedArgs
	if previous == args && m.running == base.Name {
		m.appProfiles = profiles
		return true
	}
	if !m.applyZapretArgs(base.Name, args) {
		if previous == "" || !m.applyZapretArgs(base.Name, previous) {
			m.appProfiles = nil
		}
		return false
	}
	m.appProfiles = profiles
	m.lastScopedReload = time.Now()
	return true
}

func (m *zapret2) reviewScopedProfiles(now time.Time) {
	if len(m.appProfiles) == 0 || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return
	}
	current := m.index(m.running)
	if current < 0 {
		return
	}
	profiles := slices.Clone(m.appProfiles)
	next := slices.DeleteFunc(profiles, func(p zapretApplicationProfile) bool {
		return !zapretApplicationAutoEnabled() || !p.Expires.After(now) ||
			!p.allowed() || p.Failures >= 2
	})
	if len(next) != len(m.appProfiles) {
		if !m.installScopedProfiles(m.strat[current], next) {
			m.setSt(1, active(zUnit), "Проверка прикладных профилей", "Не удалось обновить набор профилей")
		}
		return
	}
	if m.poolBusy || !currentResourceBudget().HTTPSDiagnostics || m.nfqDiagnosticPressure(now) {
		return
	}
	i := 0
	for j := range next {
		if next[j].Checked.Before(next[i].Checked) {
			i = j
		}
	}
	profile := &next[i]
	if now.Sub(profile.Checked) < 30*time.Second {
		return
	}
	profile.Checked = now
	target := zapretRecoveryTarget(profile.Target)
	if m.probeRecoveryApplicationLocked(context.Background(), target, wanIface()) {
		if currentZapretPathProof(target, wanIface(), time.Now()).Cause == "responding" {
			profile.Failures = 0
			profile.Expires = now.Add(30 * time.Minute)
		} else {
			profile.Failures++
		}
	}
	m.appProfiles = next
}

func scopedZapretProfilesView() []map[string]any {
	m, ok := mod("zapret").(*zapret2)
	if !ok || !m.tk.TryLock() {
		return nil
	}
	defer m.tk.Unlock()
	var rows []map[string]any
	for _, p := range m.appProfiles {
		rows = append(rows, map[string]any{"host": p.Target.Host, "address": p.Target.Address.String(),
			"transport": p.Target.Transport, "strategy": p.Revision, "expires": p.Expires.Unix(),
			"checked": p.Checked.Unix(), "failures": p.Failures})
	}
	return rows
}
