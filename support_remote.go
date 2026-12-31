package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"vpnguard/internal/command"
	"vpnguard/internal/support"
)

// An explicit service override (including off) always wins over panel setup.
func supportMode() string {
	dir := os.Getenv("VPNGUARD_SUPPORT_DIR")
	if dir == "" && (tailscaleEnabled() || supportRunning()) {
		return "web-tailnet"
	}
	return dir
}

var activeSupport atomic.Pointer[support.Session]

func supportRunning() bool { return activeSupport.Load() != nil }
func (m *remoteMod) protectedAction(id string) (string, error) {
	dir := supportMode()
	if id == "disable" {
		message := "Защищённая диагностика выключена"
		if current := activeSupport.Load(); current != nil {
			if current.DirectMode() == "probe" {
				message = "Страница проверки закрыта"
			}
			current.Close()
			activeSupport.CompareAndSwap(current, nil)
		}
		m.tickLocked()
		Decide("INFO", "%s", message)
		return message, nil
	}
	if id != "support" || supportRunning() || !filepath.IsAbs(dir) {
		return "", errors.New("защищённая диагностика недоступна")
	}
	return m.startProtectedLocked(dir, tailscaleEnabled())
}

func (m *remoteMod) startProtectedLocked(dir string, tail bool) (string, error) {
	// Do not let old credentials return after removing the service override.
	if err := setConfigValues(map[string]string{"remote.enabled": "false", "remote.allowActions": "false", "remote.token": "", "remote.until": ""}); err != nil {
		return "", err
	}
	s, err := support.StartWithTransport(dir, time.Hour, supportReport, m.supportAudit, tail)
	if err != nil {
		if errors.Is(err, support.ErrTailCert) || errors.Is(err, support.ErrTailnet) || errors.Is(err, support.ErrTailConfig) || errors.Is(err, support.ErrListen) {
			return "", err
		}
		return "", errors.New("не удалось открыть диагностику. Проверьте допуск, права каталога, ключи, сертификат и адреса")
	}
	m.trackSupport(s)
	return m.Status().State, nil
}

func (m *remoteMod) trackSupport(s *support.Session) {
	activeSupport.Store(s)
	go func() {
		<-s.Done()
		m.tk.Lock()
		defer m.tk.Unlock()
		if activeSupport.CompareAndSwap(s, nil) {
			m.tickLocked()
			if s.DirectMode() == "probe" {
				Decide("INFO", "Страница проверки закрыта")
			} else {
				Decide("INFO", "Сеанс защищённой диагностики завершён")
			}
		}
	}()
	m.tickLocked()
	if s.DirectMode() == "probe" {
		Decide("INFO", "Публичная проверка TCP %d включена до %s", s.CheckPort(), s.End().Format(time.RFC3339))
	} else {
		if s.DirectMode() == "openssh" || s.DirectMode() == "combined" {
			Decide("WARN", "Открыт вход в Linux через OpenSSH до %s", s.End().Format(time.RFC3339))
		} else if slices.Contains(s.DiagnosticCommands(), "refresh") {
			Decide("WARN", "Разрешён запуск диагностических тестов (%s) до %s", s.DirectMode(), s.End().Format(time.RFC3339))
		} else {
			Decide("WARN", "Защищённая диагностика включена до %s", s.End().Format(time.RFC3339))
		}
	}
}

// Include current session counters on every panel refresh, even between ticks.
func (m *remoteMod) Status() Status {
	st := m.base.Status()
	if s := activeSupport.Load(); s != nil {
		if via, tcp, requests := s.ReplyStatus(); via != "" {
			label := "Подготовлено отчётов"
			if s.DirectMode() == "probe" {
				label = "Запросов страницы"
			}
			st.KV = append(st.KV, [2]string{"Приём и ответ", via}, [2]string{"Принято TCP-соединений", strconv.FormatUint(tcp, 10)}, [2]string{label, strconv.FormatUint(requests, 10)})
		} else if s.DirectMode() == "probe" {
			st.KV = append(st.KV, [2]string{"HTTP", s.CheckURL()})
		}
	}
	return st
}

func (m *remoteMod) protectedStatus() {
	if s := activeSupport.Load(); s != nil {
		if s.DirectMode() == "probe" {
			m.setSt(0, true, "Страница проверки открыта до "+s.End().Format("15:04 MST"), "Откройте внешний адрес роутера по HTTP через мобильную сеть. Проверка не открывает отчёты и управление.", [2]string{"Порт TCP", strconv.Itoa(s.CheckPort())})
			return
		}
		https, ssh := s.Endpoints()
		var kv [][2]string
		transport := ""
		if https != "" {
			transport = "HTTPS"
			if s.DirectMode() == "http" || s.DirectMode() == "sealed" {
				transport = "HTTP"
			}
			kv = append(kv, [2]string{transport, strings.ToLower(transport) + "://" + https + support.Path})
		}
		if s.SSHEnabled() {
			if transport != "" {
				transport += " и "
			}
			transport += "SSH"
			kv = append(kv, [2]string{"SSH", ssh})
		}
		if s.DirectMode() == "sealed" {
			transport = "Внешний HTTP · AES-GCM"
		}
		if s.Tailscale() {
			transport = "Tailscale · " + transport
		}
		rights := "Только чтение."
		if s.DirectMode() == "openssh" || s.DirectMode() == "combined" {
			transport = "OpenSSH"
			rights = "Полный вход в Linux с правами выбранного пользователя."
		}
		if names := s.DiagnosticCommands(); len(names) > 1 {
			kv = append(kv, [2]string{"Доступные команды", strings.Join(names, ", ")})
			if slices.Contains(names, "refresh") {
				rights = "Разрешены чтение и запуск диагностических тестов."
			}
		}
		if s.DirectMode() == "combined" {
			transport = "HTTPS + HTTP (VG1) + OpenSSH"
			rights = "Запуск тестов и полный терминал с правами выбранного пользователя Linux."
		}
		m.setSt(0, true, transport+" до "+s.End().Format("02.01 15:04 MST"), rights+" Указаны адреса прослушивания на шлюзе. Перезапуск агента завершит сеанс.", kv...)
	} else if (filepath.IsAbs(supportMode()) || webTailMode()) && tailscaleEnabled() {
		m.setSt(-1, false, "Tailscale · сеанс закрыт", "При открытии сеанса проверяются адрес tailscale0, сертификат, ключи и доступность портов.")
	} else if filepath.IsAbs(supportMode()) {
		m.setSt(-1, false, "Выключена", "Защищённый режим. Оба порта закрыты. Обычный доступ по X-Token отключён.")
	} else {
		m.setSt(-1, false, "Запрещена", "Удалённая диагностика отключена в параметрах службы.")
	}
}

// Only numeric counters from the local observer are exposed. A missing,
// offline or stale observer is never presented as a healthy Core.
type coreObservation struct {
	AtMS                 int64
	Revision, Generation uint64
	Ready                bool
	Rights               struct {
		QueueLimit, Queued int
		Modules            *struct {
			Installed, Enabled, Subscribers int
			Starts, Deliveries              uint64
			AtMS                            int64
		}
	}
}

func observeCore(now time.Time) *coreObservation {
	live, _ := inspectCore(now)
	return live
}

// The diagnostic reason is a fixed tag. Never forward a path, OS error or
// arbitrary controller state from the host to a remote operator.
func inspectCore(now time.Time) (*coreObservation, string) {
	dir := os.Getenv("VPNGUARD_OBSERVATION_DIR")
	if dir == "" {
		return nil, "not_configured"
	}
	if !filepath.IsAbs(dir) {
		return nil, "invalid_directory"
	}
	st, e := os.Lstat(dir)
	if errors.Is(e, os.ErrNotExist) {
		return nil, "directory_missing"
	}
	if e != nil {
		return nil, "directory_unavailable"
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, "unsafe_directory"
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, "directory_unavailable"
	}
	defer root.Close()
	info, e := root.Lstat("latest.json")
	if errors.Is(e, os.ErrNotExist) {
		return nil, "snapshot_missing"
	}
	if e != nil {
		return nil, "snapshot_unavailable"
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, "unsafe_snapshot"
	}
	if info.Size() > 65536 {
		return nil, "oversized"
	}
	f, e := root.Open("latest.json")
	if e != nil {
		return nil, "snapshot_unavailable"
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0077 != 0 {
		return nil, "snapshot_changed"
	}
	data, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil {
		return nil, "snapshot_unavailable"
	}
	if len(data) > 65536 {
		return nil, "oversized"
	}
	var r struct {
		State string
		Live  *coreObservation
	}
	if json.Unmarshal(data, &r) != nil {
		return nil, "invalid_snapshot"
	}
	switch r.State {
	case "online":
		if r.Live == nil {
			return nil, "missing_live"
		}
	case "listening", "offline", "revoked":
		return nil, r.State
	default:
		return nil, "invalid_state"
	}
	live := r.Live
	if live.AtMS < now.Add(-15*time.Second).UnixMilli() {
		return nil, "stale"
	}
	if live.AtMS > now.UnixMilli() {
		return nil, "future"
	}
	if live.Rights.Queued < 0 || live.Rights.QueueLimit < 1 || live.Rights.QueueLimit > 64 || live.Rights.Queued > live.Rights.QueueLimit {
		return nil, "invalid_queue"
	}
	return live, "online"
}

// Snapshot the fixed event ring without the cursor or free-form journal text.
func supportEvents() []diagnosticEvent {
	l := &controllerEvents
	l.mu.Lock()
	defer l.mu.Unlock()
	count := min(l.last, uint64(len(l.ring)))
	out := make([]diagnosticEvent, 0, count)
	for i := l.last - count; i < l.last; i++ {
		out = append(out, l.ring[i%uint64(len(l.ring))])
	}
	return out
}

func supportReport(ctx context.Context) ([]byte, error) {
	now := time.Now()
	snapshot := readDiagnosticSnapshotV1()
	storage := map[string]int64{}
	if db := os.Getenv("VPNGUARD_DIAGNOSTIC_DB"); filepath.IsAbs(db) {
		for key, suffix := range map[string]string{"sqlite": "", "wal": "-wal", "shm": "-shm"} {
			if st, err := os.Lstat(db + suffix); err == nil && st.Mode().IsRegular() {
				storage[key] = st.Size()
			}
		}
	}
	levels := map[string]int{"INFO": 0, "WARN": 0, "ERROR": 0}
	for _, line := range snapshotAgentLog() {
		if _, known := levels[line.Lvl]; known {
			levels[line.Lvl]++
		}
	}
	return json.Marshal(map[string]any{
		"schemaVersion": 1, "buildID": BuildID, "at": now.UTC(), "agent": snapshot, "explanation": explainDiagnosticSnapshot(snapshot),
		"network": supportNetwork(ctx), "resources": gatewayResources(), "logLevels": levels, "events": supportEvents(), "core": observeCore(now), "coreTrial": trialSnapshot(), "storageBytes": storage,
		"flows": flowsMod.snapshotCounts(), "dpi": flowsMod.diagnosticDPI(), "linkQuality": diagnosticQualityWindow(),
		"applications": summarizeApplications(now), "egress": summarizeEgress(now.Unix()),
		"telemetry": telemetry.diagnosticWindow(now.Unix()),
	})
}

// A failed command omits its measurement. Commands, arguments and the output
// schema are fixed locally. Never include the raw ruleset or peer identifiers.
func supportNetwork(parent context.Context) map[string]uint64 {
	out := map[string]uint64{}
	if wgEnabled() {
		metrics := wgMod.Metrics()
		if n, ok := metrics["clients"]; ok && n >= 0 {
			out["wgClientsOnline"] = uint64(n)
		}
	}
	if !liveKernel() {
		return out
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	for _, q := range []struct {
		name, program string
		args          []string
	}{
		{"rulesIPv4", "ip", []string{"-4", "-o", "rule", "show"}},
		{"rulesIPv6", "ip", []string{"-6", "-o", "rule", "show"}},
		{"routesIPv4", "ip", []string{"-4", "-o", "route", "show", "table", "all"}},
		{"routesIPv6", "ip", []string{"-6", "-o", "route", "show", "table", "all"}},
		{"nftTables", "nft", []string{"list", "tables"}},
	} {
		if ctx.Err() != nil {
			break
		}
		var n uint64
		_, _, code := command.Run(ctx, 500*time.Millisecond, "", q.program, q.args, true, func(s string) {
			if strings.TrimSpace(s) != "" {
				n++
			}
		})
		if code == 0 {
			out[q.name] = n
		}
	}
	for _, suffix := range []string{"count", "max"} {
		if b, e := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_" + suffix); e == nil {
			if n, e := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); e == nil {
				out["conntrack_"+suffix] = n
			}
		}
	}
	return out
}
