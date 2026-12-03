package main

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDecisionArchiveTextRoundTrip(t *testing.T) {
	input := []LogLine{{T: strings.Repeat("x", 63) + "Я", Lvl: strings.Repeat("x", 15) + "Я", Text: strings.Repeat("x", 4092) + "🌐Я"}}
	want := LogLine{T: strings.Repeat("x", 63), Lvl: strings.Repeat("x", 15), Text: strings.Repeat("x", 4092) + "…"}
	for i := 0; i < 3; i++ {
		got := cleanHistoryDecisions(input)
		if got[0] != want || !utf8.ValidString(got[0].Text) {
			t.Fatalf("round %d: unexpected timestamp/level/text lengths %d/%d/%d", i, len(got[0].T), len(got[0].Lvl), len(got[0].Text))
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, &input); err != nil {
			t.Fatal(err)
		}
	}
}
