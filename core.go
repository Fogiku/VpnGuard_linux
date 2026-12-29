// VpnGuard для Linux — ядро: настройки, журнал, журнал решений, события, ограничитель повторов.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"vpnguard/internal/storage"
)

// Keep the numeric agent version for archive and installer compatibility.
const Version = "1.9.186"
const BuildID = Version + "-experimental.1"

var (
	DataDir       string
	Sim           bool
	S             Sys
	gatewayConfig = newConfigurationStore()
	logMu         sync.Mutex
	logRing       agentLogBuffer
	decRing       []LogLine
	limMu         sync.Mutex
	limits        = map[string][]time.Time{}
)

type LogLine struct {
	T    string `json:"t"`
	Lvl  string `json:"lvl"` // INFO, WARN, ERROR
	Text string `json:"text"`
}

// Only writers wait for persistence. Readers see the last published
// generation while an update is being validated or synced to disk.
type configurationStore struct {
	writer sync.Mutex
	mu     sync.RWMutex
	values map[string]string
}

func newConfigurationStore() *configurationStore {
	return &configurationStore{values: map[string]string{}}
}
func (s *configurationStore) get(key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.values[key]
	return v, ok
}
func (s *configurationStore) snapshot() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return maps.Clone(s.values)
}

// Writers hold writer across read-modify-write. No map is edited in place.
func (s *configurationStore) publish(next map[string]string) {
	s.mu.Lock()
	s.values = next
	s.mu.Unlock()
}
func (s *configurationStore) update(write func(map[string]string) error) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	next := s.snapshot()
	err := write(next)
	var committed *storage.DurabilityError
	if err == nil || errors.As(err, &committed) {
		s.publish(next)
	}
	return err
}
func loadCfg() error {
	gatewayConfig.writer.Lock()
	defer gatewayConfig.writer.Unlock()
	b, err := os.ReadFile(filepath.Join(DataDir, "config.json"))
	loaded := map[string]string{}
	if err == nil {
		if err := json.Unmarshal(b, &loaded); err != nil {
			return fmt.Errorf("config.json: %w", err)
		}
		if loaded == nil {
			return fmt.Errorf("config.json: ожидается объект с настройками")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	gatewayConfig.publish(loaded)
	return nil
}
func cfg(key, def string) string {
	if v, ok := gatewayConfig.get(key); ok {
		return v
	}
	return def
}
func cfgInt(key string, def int) int {
	if n, err := strconv.Atoi(cfg(key, "")); err == nil {
		return n
	}
	return def
}
func cfgBool(key string, def bool) bool {
	v := cfg(key, "")
	if v == "" {
		return def
	}
	return v == "true" || v == "1"
}

const releasePendingFile = "release-pending.json"

func requireNoRelease() error {
	_, err := os.Stat(filepath.Join(DataDir, releasePendingFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("ожидается подтверждение или откат обновления VpnGuard")
}

func lockConfigWrite() (func(), error) {
	release, err := lockGatewayFile("config.lock")
	if err != nil {
		return nil, err
	}
	if err = requireNoRelease(); err != nil {
		release()
		return nil, err
	}
	if err = requireNoNetplanChange(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}
func setCfg(key, val string) error {
	return setConfigValues(map[string]string{key: val})
}

func setConfigValues(values map[string]string) error {
	unlock, err := lockConfigWrite()
	if err != nil {
		return err
	}
	defer unlock()
	return gatewayConfig.update(func(next map[string]string) error {
		maps.Copy(next, values)
		return saveJSON("config.json", next)
	})
}

func saveFile(name string, b []byte) error {
	return savePrivateFile(filepath.Join(DataDir, name), b)
}

func savePrivateFile(p string, b []byte) error {
	return saveFileWithMode(p, b, 0o600)
}

func saveFileWithMode(p string, b []byte, mode os.FileMode) error { return storage.Replace(p, b, mode) }
func loadJSON(name string, v any) bool {
	b, err := os.ReadFile(filepath.Join(DataDir, name))
	return err == nil && json.Unmarshal(b, v) == nil
}
func saveJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return saveFile(name, b)
}

// The caller holds logMu while adding an entry or taking a snapshot.
type agentLogBuffer struct {
	entries     [500]LogLine
	next, count int
}

func (b *agentLogBuffer) add(line LogLine) {
	b.entries[b.next] = line
	b.next = (b.next + 1) % len(b.entries)
	if b.count < len(b.entries) {
		b.count++
	}
}

func (b *agentLogBuffer) snapshot() []LogLine {
	out := make([]LogLine, b.count)
	start := (b.next + len(b.entries) - b.count) % len(b.entries)
	copied := copy(out, b.entries[start:])
	copy(out[copied:], b.entries[:b.next])
	return out
}

func snapshotAgentLog() []LogLine {
	logMu.Lock()
	defer logMu.Unlock()
	return logRing.snapshot()
}

func push(ring *[]LogLine, max int, l LogLine) {
	*ring = append(*ring, l)
	if len(*ring) > max {
		*ring = (*ring)[len(*ring)-max:]
	}
}

var diskLog = storage.Journal{FileBytes: 4 << 20, TotalBytes: 32 << 20, Days: 14}

// Log — обычный журнал агента (файл data/logs + последние 500 строк для веба).
func Log(lvl, format string, a ...any) {
	now := time.Now()
	l := LogLine{now.Format("2006-01-02 15:04:05"), lvl, fmt.Sprintf(format, a...)}
	if len(l.Text) > 16384 {
		l.Text = l.Text[:16384] + "…"
	}
	logMu.Lock()
	logRing.add(l)
	logMu.Unlock()
	if err := diskLog.Append(filepath.Join(DataDir, "logs"), now, fmt.Sprintf("%s [%s] %s\n", l.T, l.Lvl, l.Text)); err != nil && allow("agent.log.write", 1, time.Minute) {
		fmt.Fprintln(os.Stderr, "Запись журнала VpnGuard:", err)
	}
}

// Decide — журнал решений: что агент увидел и что сделал. Это основа «детального поиска проблем».
func Decide(lvl, format string, a ...any) {
	l := LogLine{time.Now().Format("2006-01-02 15:04:05"), lvl, fmt.Sprintf(format, a...)}
	logMu.Lock()
	push(&decRing, 200, l)
	logMu.Unlock()
	Log(lvl, "решение: %s", l.Text)
}
func snapshotLog(ring *[]LogLine) []LogLine {
	logMu.Lock()
	defer logMu.Unlock()
	out := make([]LogLine, len(*ring))
	copy(out, *ring)
	return out
}

// allow — не больше n действий key за окно win (например, 5 перезапусков службы за 30 минут).
func allow(key string, n int, win time.Duration) bool {
	limMu.Lock()
	defer limMu.Unlock()
	now := time.Now()
	var keep []time.Time
	for _, t := range limits[key] {
		if now.Sub(t) < win {
			keep = append(keep, t)
		}
	}
	if len(keep) >= n {
		limits[key] = keep
		return false
	}
	limits[key] = append(keep, now)
	return true
}
