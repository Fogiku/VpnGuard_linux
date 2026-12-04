package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoryRestartPreservesDataAndGaps(t *testing.T) {
	oldDir, oldRing := DataDir, snapshotLog(&decRing)
	defer func() { DataDir, decRing = oldDir, oldRing }()
	DataDir = t.TempDir()
	decRing = []LogLine{{"2026-11-17 00:00:00", "INFO", "decision"}}
	s := &historyStore{}
	s.add(10000, map[string]float64{"vpn.level": 0, "vpn.rx": 42, "removed": 7})
	s.add(10005, map[string]float64{"vpn.level": 2, "vpn.rx": 21})
	if err := s.flush(10006); err != nil {
		t.Fatal(err)
	}
	loaded, decisions := loadHistory(10020)
	if loaded.lastError != "" || len(decisions) != 1 || decisions[0].Text != "decision" {
		t.Fatal("checkpoint not restored", loaded.lastError, decisions)
	}
	loaded.add(10020, map[string]float64{"new.level": 0})
	view := loaded.view(10020)
	times, series := view["t"].([]int64), view["series"].(map[string][]*float64)
	if len(times) != 5 || *series["vpn.rx"][0] != 42 || series["vpn.rx"][2] != nil || series["removed"][1] != nil || series["new.level"][0] != nil || *series["new.level"][4] != 0 {
		t.Fatal("missing data was shifted or replaced by zero", view)
	}
}

func TestHistoryWriteFailureKeepsMemoryAndRecovers(t *testing.T) {
	oldDir := DataDir
	defer func() { DataDir = oldDir }()
	DataDir = t.TempDir()
	path := filepath.Join(DataDir, "telemetry.json")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	s := &historyStore{}
	s.add(10000, map[string]float64{"vpn.level": 0})
	if err := s.flush(10000); err == nil || s.lastError == "" || len(s.samples) != 1 {
		t.Fatal("storage error lost or memory dropped")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.flush(10005); err != nil || s.lastError != "" || s.savedAt != 10005 {
		t.Fatal("storage did not recover", err)
	}
}

func TestHistoryCorruptionAndRetentionLimits(t *testing.T) {
	oldDir := DataDir
	defer func() { DataDir = oldDir }()
	DataDir = t.TempDir()
	path := filepath.Join(DataDir, "telemetry.json")
	for _, contents := range []string{`{`, `{"version":99}`, strings.Repeat(" ", historyBytes+1)} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		s, _ := loadHistory(10000)
		if s.lastError == "" || len(s.samples) != 0 {
			t.Fatal("invalid archive accepted")
		}
	}
	s := &historyStore{}
	for i := int64(0); i <= 800; i++ {
		s.add(10000+i*5, map[string]float64{"vpn.rx": float64(i), "invalid": math.Inf(1)})
	}
	if len(s.samples) != 720 {
		t.Fatal("sample retention exceeded", len(s.samples))
	}
	if err := s.flush(14000); err != nil {
		t.Fatal(err)
	}
	loaded, _ := loadHistory(17605)
	if loaded.lastError != "" || len(loaded.samples) != 0 {
		t.Fatal("old samples retained", loaded.lastError)
	}
}

func TestHistoryByteLimitAndSeriesChurn(t *testing.T) {
	oldDir, oldRing := DataDir, snapshotLog(&decRing)
	defer func() { DataDir, decRing = oldDir, oldRing }()
	DataDir = t.TempDir()
	decRing = []LogLine{{T: "2026-11-17", Lvl: "INFO", Text: strings.Repeat("x", 20000)}}
	s := &historyStore{}
	for i := 0; i < 720; i++ {
		values := map[string]float64{}
		for j := 0; j < 140; j++ {
			values[fmt.Sprintf("metric.%s.%d.%d", strings.Repeat("a", 80), i, j)] = 123456789.123456
		}
		s.add(10000+int64(i)*5, values)
	}
	view := s.view(13595)
	if len(view["series"].(map[string][]*float64)) > historySeries {
		t.Fatal("series churn exceeded response budget")
	}
	if err := s.flush(13595); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(DataDir, "telemetry.json"))
	if err != nil || len(data) > historyBytes {
		t.Fatal("disk budget exceeded", err, len(data))
	}
	var archive historyArchive
	if err := json.Unmarshal(data, &archive); err != nil || len(archive.Samples) >= 720 || len(archive.Decisions[0].Text) > 4100 {
		t.Fatal("compaction failed", err)
	}
	if len(archive.Samples) == 0 || archive.Samples[len(archive.Samples)-1].At != 13595 {
		t.Fatal("latest measurement missing")
	}
	oldest := archive.Samples[0].At
	previous := map[string]float64{}
	idx := int((oldest-10000)/5) - 1
	for j := 0; j < 140; j++ {
		previous[fmt.Sprintf("metric.%s.%d.%d", strings.Repeat("a", 80), idx, j)] = 123456789.123456
	}
	extra, err := json.Marshal(historySample{oldest - 5, cleanHistoryValues(previous)})
	if err != nil || len(data)+len(extra)+1 <= historyBytes {
		t.Fatalf("discarded a sample that fits: archive %d bytes, previous sample %d", len(data), len(extra))
	}
	liveTimes := s.view(13595)["t"].([]int64)
	if len(liveTimes) != 720 || liveTimes[0] != 10000 {
		t.Fatalf("saving shortened the live chart to %d samples", len(liveTimes))
	}
	restored, _ := loadHistory(13595)
	restoredTimes := restored.view(13595)["t"].([]int64)
	if restored.lastError != "" || len(restoredTimes) != len(archive.Samples) || restoredTimes[0] != oldest || restoredTimes[len(restoredTimes)-1] != 13595 {
		t.Fatal("restored chart does not match checkpoint")
	}

}

func TestHistoryViewExpiredWindow(t *testing.T) {
	s := &historyStore{}
	s.add(10000, map[string]float64{"vpn.rx": 1})
	view := s.view(13600)
	if len(view["t"].([]int64)) != 0 || len(view["series"].(map[string][]*float64)) != 0 {
		t.Fatal("expired samples produced a nonempty chart")
	}
}

func BenchmarkHistoryView(b *testing.B) {
	values := map[string]float64{}
	for i := 0; i < 32; i++ {
		values[fmt.Sprintf("metric.%d", i)] = float64(i)
	}
	s := &historyStore{}
	for i := 0; i < 720; i++ {
		s.add(10000+int64(i)*5, values)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.view(13595)
	}
}

func BenchmarkHistoryRollingAppend(b *testing.B) {
	values := map[string]float64{}
	for i := 0; i < 32; i++ {
		values[fmt.Sprintf("metric.%d", i)] = float64(i)
	}
	s := &historyStore{}
	const slots = int(historySeconds / historyStep)
	for i := 0; i < slots; i++ {
		s.add(10000+int64(i)*historyStep, values)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.add(10000+int64(i+slots)*historyStep, values)
	}
}

func TestHistoryPointsAcrossBlocks(t *testing.T) {
	store := &historyStore{}
	const slots = 300
	want := make([]*float64, slots)
	for i := 0; i < slots; i++ {
		if i%7 == 1 {
			continue
		}
		value := float64(i)
		want[i] = &value
		store.add(10000+int64(i)*historyStep, map[string]float64{"rate": value})
	}
	got := store.view(10000 + (slots-1)*historyStep)["series"].(map[string][]*float64)["rate"]
	actual, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(actual) != string(expected) {
		t.Fatal("history lost a reading or a gap at serialization")
	}
}

func TestHistoryClockRollback(t *testing.T) {
	oldDir := DataDir
	DataDir = t.TempDir()
	t.Cleanup(func() { DataDir = oldDir })
	s := &historyStore{}
	for _, at := range []int64{10000, 10005, 10100} {
		s.add(at, map[string]float64{"rate": 1})
	}
	if err := s.flush(10100); err != nil {
		t.Fatal(err)
	}
	restored, _ := loadHistory(10005)
	for _, store := range []*historyStore{s, restored} {
		store.add(10005, map[string]float64{"rate": 0})
		store.add(10010, map[string]float64{"rate": 2})
		rows := store.view(10010)["series"].(map[string][]*float64)["rate"]
		if store.lastError != "" || len(rows) != 3 || rows[0] == nil || *rows[0] != 1 || rows[1] == nil || *rows[1] != 0 || rows[2] == nil || *rows[2] != 2 || store.samples[len(store.samples)-1].At != 10010 {
			t.Fatal("valid past or fresh measurements lost after clock rollback")
		}
	}
}
