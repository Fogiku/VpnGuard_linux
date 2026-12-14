package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"vpnguard/internal/panelapi"
)

const historyStep = int64(5)
const historySeconds = int64(3600)
const historyBytes = 4 << 20
const historySeries = 128

type historySample struct {
	At     int64              `json:"at"`
	Values map[string]float64 `json:"values"`
}
type historyArchive struct {
	MeduzaProbes []meduzaProbeSeries `json:"meduzaProbes,omitempty"`
	Version      int                 `json:"version"`
	SavedAt      int64               `json:"savedAt"`
	Samples      []historySample     `json:"samples"`
	Decisions    []LogLine           `json:"decisions"`
}
type historyStore struct {
	renderMu sync.Mutex
	revision uint64
	cached   historyCache

	mu        sync.Mutex
	writeMu   sync.Mutex
	samples   []historySample
	savedAt   int64
	lastError string
}

var telemetry *historyStore

func cleanHistoryValues(values map[string]float64) map[string]float64 {
	out := make(map[string]float64, min(len(values), historySeries))
	var keys []string
	for key, value := range values {
		if len(key) > 128 || math.IsNaN(value) || math.IsInf(value, 0) {
			continue
		}
		if len(values) <= historySeries {
			out[key] = value
		} else {
			keys = append(keys, key)
		}
	}
	if len(keys) > historySeries {
		sort.Strings(keys)
		keys = keys[:historySeries]
	}
	for _, key := range keys {
		out[key] = values[key]
	}
	return out
}

func (s *historyStore) add(at int64, values map[string]float64) {
	at = at / historyStep * historyStep
	values = cleanHistoryValues(values)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision++
	first := 0
	for first < len(s.samples) && s.samples[first].At <= at-historySeconds {
		first++
	}
	if first > 0 {
		clear(s.samples[:first])
		s.samples = s.samples[first:]
	}
	// The live sampler runs sequentially. A decreasing timestamp starts a new
	// timeline; keep the valid prefix and resume recording immediately.
	for len(s.samples) > 0 && s.samples[len(s.samples)-1].At > at {
		last := len(s.samples) - 1
		s.samples[last] = historySample{}
		s.samples = s.samples[:last]
	}
	if n := len(s.samples); n > 0 && s.samples[n-1].At == at {
		s.samples[n-1].Values = values
		return
	}
	s.samples = append(s.samples, historySample{at, values})
}

func loadHistory(now int64) (*historyStore, []LogLine) {
	s := &historyStore{}
	// Убираем только временные файлы собственного атомарного checkpoint после аварии.
	if entries, err := os.ReadDir(DataDir); err == nil {
		for _, entry := range entries {
			if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), ".telemetry.json.") && strings.HasSuffix(entry.Name(), ".tmp") {
				_ = os.Remove(filepath.Join(DataDir, entry.Name()))
			}
		}
	}
	f, err := os.Open(filepath.Join(DataDir, "telemetry.json"))
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		s.lastError = err.Error()
		return s, nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, historyBytes+1))
	var archive historyArchive
	if err == nil && len(data) > historyBytes {
		err = fmt.Errorf("история превышает 4 МиБ")
	}
	if err == nil {
		err = json.Unmarshal(data, &archive)
	}
	if err == nil && (archive.Version != 1 || len(archive.Samples) > int(historySeconds/historyStep)) {
		err = fmt.Errorf("неподдерживаемая история мониторинга")
	}
	if err != nil {
		s.lastError = err.Error()
		return s, nil
	}
	var previous int64
	for _, sample := range archive.Samples {
		if sample.At <= previous || sample.At%historyStep != 0 {
			s.lastError = "нарушен порядок времени истории"
			s.samples = nil
			return s, nil
		}
		previous = sample.At
		if sample.At > now-historySeconds && sample.At <= now {
			s.add(sample.At, sample.Values)
		}
	}
	if m, ok := mod("meduza").(*meduza); ok && moduleOperational(m) {
		m.restoreProbeHistory(archive.MeduzaProbes)
	}
	s.savedAt = archive.SavedAt
	return s, cleanHistoryDecisions(archive.Decisions)
}

// Keep the marker inside the archive field's byte limit so repeated saves are stable.
func truncateHistoryField(value string, limit int, marker string) string {
	if len(value) <= limit {
		return value
	}
	end := limit - len(marker)
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + marker
}

func cleanHistoryDecisions(lines []LogLine) []LogLine {
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	out := append([]LogLine(nil), lines...)
	for i := range out {
		out[i].Text = truncateHistoryField(out[i].Text, 4096, "…")
		out[i].T = truncateHistoryField(out[i].T, 64, "")
		out[i].Lvl = truncateHistoryField(out[i].Lvl, 16, "")
	}
	return out
}

// Keep the newest contiguous sequence that fits the encoded byte budget.
func encodeHistoryArchive(archive *historyArchive) ([]byte, error) {
	if len(archive.Samples) == 0 {
		data, err := json.Marshal(archive)
		if err == nil && len(data) > historyBytes {
			return nil, fmt.Errorf("метаданные истории превышают 4 МиБ")
		}
		return data, err
	}
	wire := struct {
		*historyArchive
		Samples []json.RawMessage `json:"samples"`
	}{archive, make([]json.RawMessage, 0, len(archive.Samples))}
	metadata, err := json.Marshal(wire)
	if err != nil {
		return nil, err
	}
	remaining := historyBytes - len(metadata)
	if remaining < 0 {
		return nil, fmt.Errorf("метаданные истории превышают 4 МиБ")
	}
	for i := len(archive.Samples) - 1; i >= 0; i-- {
		point, err := json.Marshal(archive.Samples[i])
		if err != nil {
			return nil, err
		}
		size := len(point)
		if len(wire.Samples) > 0 {
			size++
		} // comma between samples
		if size > remaining {
			break
		}
		remaining -= size
		wire.Samples = append(wire.Samples, point)
	}
	slices.Reverse(wire.Samples)
	return json.Marshal(wire)
}

func (s *historyStore) flush(now int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	archive := historyArchive{Version: 1, SavedAt: now, Samples: append([]historySample(nil), s.samples...)}
	s.mu.Unlock()
	if m, ok := mod("meduza").(*meduza); ok && moduleOperational(m) {
		m.mu.Lock()
		archive.MeduzaProbes = append([]meduzaProbeSeries(nil), m.probeHistory...)
		m.mu.Unlock()
	}
	archive.Decisions = cleanHistoryDecisions(snapshotLog(&decRing))
	first := 0
	for first < len(archive.Samples) && archive.Samples[first].At <= now-historySeconds {
		first++
	}
	archive.Samples = archive.Samples[first:]
	data, err := encodeHistoryArchive(&archive)
	if err == nil {
		err = saveFile("telemetry.json", data)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision++
	if err != nil {
		s.lastError = err.Error()
		return err
	}
	s.savedAt, s.lastError = now, ""
	return nil
}

// Immutable, single-entry cache of the complete public JSON envelope.
// Writers never wait for serialization. A concurrent sample invalidates the
// revision, so the next reader rebuilds even within the same five-second step.
type historyResponse = panelapi.Encoded
type historyCache struct {
	revision uint64
	step     int64
	data     historyResponse
}

func (s *historyStore) historyResponse(now int64) (historyResponse, error) {
	s.renderMu.Lock()
	defer s.renderMu.Unlock()
	s.mu.Lock()
	revision := s.revision
	s.mu.Unlock()
	step := now / historyStep
	if s.cached.data != nil && s.cached.revision == revision && s.cached.step == step {
		return s.cached.data, nil
	}
	data, err := json.Marshal(struct {
		OK     bool           `json:"ok"`
		Result map[string]any `json:"result"`
	}{true, s.view(now)})
	if err != nil {
		return nil, err
	}
	s.cached = historyCache{revision, step, append(data, '\n')}
	return s.cached.data, nil
}

func (s *historyStore) view(now int64) map[string]any {
	times := []int64{}
	series := map[string][]*float64{}
	s.mu.Lock()
	samples := append([]historySample(nil), s.samples...)
	saved, message := s.savedAt, s.lastError
	s.mu.Unlock()
	end := now / historyStep * historyStep
	begin := end - historySeconds + historyStep
	if len(samples) > 0 && samples[0].At > begin {
		begin = samples[0].At
	}
	if len(samples) > 0 && samples[len(samples)-1].At >= begin && begin <= end {
		times = make([]int64, (end-begin)/historyStep+1)
		for i := range times {
			times[i] = begin + int64(i)*historyStep
		}
	}
	// Ограничение действует и на объединение рядов при смене клиентов/модулей.
	allowed := map[string]bool{}
	for i := len(samples) - 1; i >= 0 && len(allowed) < historySeries; i-- {
		if samples[i].At < begin || samples[i].At > end {
			continue
		}
		// Sorting only affects the result when new keys compete for the remaining slots.
		values := samples[i].Values
		remaining := historySeries - len(allowed)
		if len(values) <= remaining {
			for key := range values {
				allowed[key] = true
			}
			continue
		}
		var keys []string
		for key := range values {
			if !allowed[key] {
				keys = append(keys, key)
			}
		}
		if len(keys) > remaining {
			sort.Strings(keys)
			keys = keys[:remaining]
		}
		for _, key := range keys {
			allowed[key] = true
		}
	}
	// Keep pointers stable for JSON null gaps without allocating one object per reading.
	var freePoints []float64
	blockSize := min(128, len(times)*len(allowed))
	for _, sample := range samples {
		if sample.At < begin || sample.At > end {
			continue
		}
		i := int((sample.At - begin) / historyStep)
		for key, value := range sample.Values {
			if !allowed[key] {
				continue
			}
			if series[key] == nil {
				series[key] = make([]*float64, len(times))
			}
			if len(freePoints) == 0 {
				freePoints = make([]float64, blockSize)
			}
			freePoints[0] = value
			series[key][i] = &freePoints[0]
			freePoints = freePoints[1:]
		}
	}
	return map[string]any{"t": times, "series": series, "storage": map[string]any{"savedAt": saved, "error": message, "maxBytes": historyBytes, "retentionSeconds": historySeconds, "checkpointSeconds": 30}}
}

func initTelemetry() {
	var decisions []LogLine
	telemetry, decisions = loadHistory(time.Now().Unix())
	logMu.Lock()
	decRing = cleanHistoryDecisions(append(decisions, decRing...))
	logMu.Unlock()
	if telemetry.lastError != "" {
		Log("WARN", "История мониторинга: %s; сбор продолжится в памяти", telemetry.lastError)
	}

}

func collectHistory(sampler *zapretHistorySampler) {
	values := map[string]float64{}
	for _, m := range Mods {
		if !moduleOperational(m) {
			continue
		}
		values[m.ID()+".level"] = float64(m.Status().Level)
		for k, v := range m.Metrics() {
			if !Sim && (m.ID() == "meduza" || m.ID() == "wg") && (k == "rx" || k == "tx") {
				continue
			}
			values[m.ID()+"."+k] = v
		}
	}
	if Sim {
		for _, c := range wgMod.Clients() {
			values["client."+c.IP] = c.Tx
		}
	}
	networkHistoryValues(values, time.Now().Unix())
	sampler.collectWindow(values)
	telemetry.add(time.Now().Unix(), values)
}
