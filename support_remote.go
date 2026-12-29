package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"vpnguard/internal/support"
)

// The operator sets this outside the configuration store. Selecting the
// protected listener also disables every legacy X-Token route.
func supportMode() string { return os.Getenv("VPNGUARD_SUPPORT_DIR") }

var activeSupport atomic.Pointer[support.Session]

func supportRunning() bool { return activeSupport.Load() != nil }
func (m *remoteMod) protectedAction(id string) (string, error) {
	dir := supportMode()
	if id == "disable" {
		if current := activeSupport.Load(); current != nil {
			current.Close()
			activeSupport.CompareAndSwap(current, nil)
		}
		m.tickLocked()
		Decide("INFO", "Защищённая диагностика выключена")
		return "Защищённая диагностика выключена", nil
	}
	if id != "support" || supportRunning() || !filepath.IsAbs(dir) {
		return "", errors.New("защищённая диагностика недоступна")
	}
	// Do not let old credentials return after removing the service override.
	if err := setConfigValues(map[string]string{"remote.enabled": "false", "remote.allowActions": "false", "remote.token": "", "remote.until": ""}); err != nil {
		return "", err
	}
	s, err := support.Start(dir, time.Hour, supportReport, func(event string) {
		if !strings.HasSuffix(event, "denied") || allow("support.rejections", 6, time.Minute) {
			Log("INFO", "Диагностика · %s", event)
		}
	})
	if err != nil {
		return "", errors.New("не удалось открыть диагностику. Проверьте допуск, права каталога, ключи, сертификат и адреса")
	}
	activeSupport.Store(s)
	go func() {
		<-s.Done()
		m.tk.Lock()
		defer m.tk.Unlock()
		if activeSupport.CompareAndSwap(s, nil) {
			m.tickLocked()
			Decide("INFO", "Сеанс защищённой диагностики завершён")
		}
	}()
	m.tickLocked()
	Decide("WARN", "Защищённая диагностика включена до %s", s.End().Format(time.RFC3339))
	return m.Status().State, nil
}

func (m *remoteMod) protectedStatus() {
	if s := activeSupport.Load(); s != nil {
		transport := "HTTPS"
		if s.SSHEnabled() {
			transport += " и SSH"
		}
		m.setSt(0, true, transport+" до "+s.End().Format("02.01 15:04 MST"), "Только чтение. Доступ отключится через час или при перезапуске агента.")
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
	dir := os.Getenv("VPNGUARD_OBSERVATION_DIR")
	if !filepath.IsAbs(dir) {
		return nil
	}
	path := filepath.Join(dir, "latest.json")
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 65536 || info.Mode().Perm()&0077 != 0 {
		return nil
	}
	data, e := os.ReadFile(path)
	var r struct {
		State string
		Live  *coreObservation
	}
	if e != nil || json.Unmarshal(data, &r) != nil || r.State != "online" || r.Live == nil {
		return nil
	}
	live := r.Live
	if live.AtMS < now.Add(-15*time.Second).UnixMilli() || live.AtMS > now.UnixMilli() || live.Rights.Queued < 0 || live.Rights.QueueLimit < 1 || live.Rights.QueueLimit > 64 || live.Rights.Queued > live.Rights.QueueLimit {
		return nil
	}
	return live
}
func supportReport() ([]byte, error) {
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
		"schemaVersion": 1, "at": now.UTC(), "agent": snapshot, "explanation": explainDiagnosticSnapshot(snapshot),
		"resources": gatewayResources(), "logLevels": levels, "core": observeCore(now), "storageBytes": storage,
		"flows": flowsMod.snapshotCounts(), "dpi": flowsMod.diagnosticDPI(), "linkQuality": diagnosticQualityWindow(),
		"applications": summarizeApplications(now), "egress": summarizeEgress(now.Unix()),
		"telemetry": telemetry.diagnosticWindow(now.Unix()),
	})
}
