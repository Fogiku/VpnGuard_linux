package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

type diskCheckSys struct {
	Sys
	t      *testing.T
	output string
	code   int
}

func (s diskCheckSys) Run(_ time.Duration, _ string, name string, args ...string) (string, int) {
	s.t.Helper()
	if name != "df" || !slices.Equal(args, []string{"--output=pcent", "/"}) {
		s.t.Fatalf("unexpected command: %s %v", name, args)
	}
	return s.output, s.code
}

func TestSystemDiskCheck(t *testing.T) {
	var check func() Finding
	for _, c := range (&inet{}).Checks() {
		if c.ID == "sys.disk" {
			check = c.Run
			break
		}
	}
	if check == nil {
		t.Fatal("sys.disk check is missing")
	}
	old := S
	t.Cleanup(func() { S = old })
	for _, tc := range []struct {
		name, output string
		code         int
		ok           bool
		wantText     string
	}{
		{"below threshold", "Use%\n 89%\n", 0, true, "занято 89%"},
		{"threshold", "Use%\n 90%\n", 0, false, "занято 90%"},
		{"near full", "Use%\n 99%\n", 0, false, "занято 99%"},
		{"full", "Use%\n100%\n", 0, false, "занято 100%"},
		{"localized heading", "Использовано\n  0%\n", 0, true, "занято 0%"},
		{"command failed", "Use%\n 89%\n", 1, false, "код df: 1"},
		{"empty output", "", 0, false, "некорректный вывод df"},
		{"missing measurement", "Use%\n", 0, false, "некорректный вывод df"},
		{"unavailable", "Use%\n-\n", 0, false, "некорректный вывод df"},
		{"missing percent sign", "Use%\n89\n", 0, false, "некорректный вывод df"},
		{"out of range", "Use%\n101%\n", 0, false, "некорректный вывод df"},
		{"negative", "Use%\n-1%\n", 0, false, "некорректный вывод df"},
		{"extra field", "Use%\nunknown 89%\n", 0, false, "некорректный вывод df"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			S = diskCheckSys{t: t, output: tc.output, code: tc.code}
			got := check()
			if got.OK != tc.ok || !strings.Contains(got.Text, tc.wantText) {
				t.Fatalf("check returned %+v, want OK=%t and text containing %q", got, tc.ok, tc.wantText)
			}
			if strings.HasPrefix(got.Text, "не удалось") && got.Hint != "" {
				t.Fatalf("unexpected disk cleanup hint for failed measurement: %q", got.Hint)
			}
		})
	}
	S = newSim()
	if got := check(); !got.OK || got.Text != "занято 37%" {
		t.Fatalf("simulated disk check returned %+v", got)
	}
}
