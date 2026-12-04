package main

import (
	"strings"
	"testing"
)

func TestAWGPreviewRefresh(t *testing.T) {
	old := S
	sim := newSim()
	S = sim
	defer func() { S = old }()
	m := &awg{}
	path := m.dir() + "/preview.conf"
	write := func(text string) {
		t.Helper()
		if err := sim.WriteFile(path, text, 0600); err != nil {
			t.Fatal(err)
		}
	}
	preview := func() string {
		for _, table := range m.Tables() {
			if table.Title == "Просмотр" {
				return table.Text
			}
		}
		return ""
	}
	write("privatekey = test-secret\r\n# PreSharedKey = test-secret\r\nPublicKey = public")
	if _, err := m.Do("view", map[string]string{"row": "preview"}); err != nil {
		t.Fatal(err)
	}
	if got := preview(); strings.Contains(got, "test-secret") || !strings.Contains(got, "PublicKey = public") || strings.Count(got, "(скрыто)") != 2 {
		t.Fatal("incorrect redaction")
	}
	write("PublicKey = updated")
	if !strings.Contains(preview(), "updated") {
		t.Fatal("stale preview")
	}
	if _, err := m.Do("delete", map[string]string{"row": "preview"}); err != nil {
		t.Fatal(err)
	}
	if preview() != "" {
		t.Fatal("deleted preview remains visible")
	}
}
