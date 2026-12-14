package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJournalLimits(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	j := Journal{FileBytes: 20, TotalBytes: 55, Days: 3}
	for _, name := range []string{"vpnguard-20261001.log", "other.log"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 6; i++ {
		for range 4 {
			if err := j.Append(dir, now.AddDate(0, 0, i), strings.Repeat("x", 14)+"\n"); err != nil {
				t.Fatal(err)
			}
		}
	}
	files, _ := os.ReadDir(dir)
	var sum int64
	for _, f := range files {
		if f.Name() == "other.log" {
			continue
		}
		info, _ := f.Info()
		sum += info.Size()
		if info.Size() > 20 || f.Name() == "vpnguard-20261001.log" {
			t.Fatal(f.Name())
		}
	}
	if sum > 55 || sum == 0 {
		t.Fatal(sum)
	}
	if _, err := os.Stat(filepath.Join(dir, "other.log")); err != nil {
		t.Fatal(err)
	}
}
func TestHistoryRetryAndSnapshot(t *testing.T) {
	var h History[int]
	h.Update(func(rows map[string]int) { rows["value"] = 1 })
	if h.Checkpoint(0, func(rows map[string]int) error {
		h.Update(func(current map[string]int) { current["value"] = 2 })
		if rows["value"] != 1 || h.View()["value"] != 2 {
			t.Fatal("snapshot changed")
		}
		return errors.New("disk")
	}) == nil {
		t.Fatal("error not returned")
	}
	saved := 0
	save := func(rows map[string]int) error { saved += rows["value"]; return nil }
	_ = h.Checkpoint(time.Hour, save)
	h.Update(func(rows map[string]int) { rows["value"] = 4 })
	_ = h.Checkpoint(time.Hour, save)
	if saved != 2 {
		t.Fatal(saved)
	}
	_ = h.Checkpoint(0, save)
	if saved != 6 {
		t.Fatal(saved)
	}
}

func TestPublishAfterRenameAndExclusiveCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile")
	injected := errors.New("directory sync")
	err := publish(path, []byte("original"), 0600, os.Rename, func(string) error { return injected })
	var committed *DurabilityError
	if !errors.As(err, &committed) || !errors.Is(err, injected) {
		t.Fatal(err)
	}
	if err := CreateExclusive(path, []byte("other"), 0600); !os.IsExist(err) {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "original" {
		t.Fatal(err)
	}
}
