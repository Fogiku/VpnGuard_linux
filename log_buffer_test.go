package main

import (
	"strconv"
	"testing"
)

func TestAgentLogWraparound(t *testing.T) {
	var b agentLogBuffer
	if got := b.snapshot(); got == nil || len(got) != 0 {
		t.Fatal("empty snapshot must serialize as an array")
	}
	for i := 0; i < 1201; i++ {
		b.add(LogLine{Text: strconv.Itoa(i)})
		if i != 0 && i != 499 && i != 500 && i != 999 && i != 1200 {
			continue
		}
		got := b.snapshot()
		expected := min(i+1, 500)
		if len(got) != expected {
			t.Fatalf("after %d writes: %d entries", i+1, len(got))
		}
		for j, entry := range got {
			if entry.Text != strconv.Itoa(i+1-expected+j) {
				t.Fatalf("incorrect order after %d writes", i+1)
			}
		}
		got[len(got)-1].Text = "changed"
		if b.snapshot()[expected-1].Text != strconv.Itoa(i) {
			t.Fatal("snapshot aliases live buffer")
		}
	}
}
func BenchmarkAgentLogAppend(b *testing.B) {
	b.Run("slice", func(b *testing.B) {
		rows := make([]LogLine, 500)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			push(&rows, 500, LogLine{Text: "event"})
		}
	})
	b.Run("ring", func(b *testing.B) {
		var rows agentLogBuffer
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			rows.add(LogLine{Text: "event"})
		}
	})
}
