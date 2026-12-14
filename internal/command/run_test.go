package command

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOversizedStreamDoesNotBlockWait(t *testing.T) {
	start := time.Now()
	var lines []string
	_, _, code := Run(t.Context(), 8*time.Second, "", "sh", []string{"-c", "printf 'first\\r\\n'; head -c 2097152 /dev/zero; sleep 20"}, false, func(s string) { lines = append(lines, s) })
	if code == 0 || time.Since(start) > 5*time.Second || !slices.Equal(lines, []string{"first", errLimit.Error()}) {
		t.Fatalf("code %d, lines %d, duration %v", code, len(lines), time.Since(start))
	}
}
func TestStreamFlushAndTimeout(t *testing.T) {
	var got []string
	_, _, code := Run(t.Context(), time.Second, "", "sh", []string{"-c", "printf 'one\\n\\ntwo'"}, false, func(s string) { got = append(got, s) })
	if code != 0 || !slices.Equal(got, []string{"one", "", "two"}) {
		t.Fatal(got, code)
	}
	start := time.Now()
	_, _, code = Run(context.Background(), 100*time.Millisecond, "", "sh", []string{"-c", "sleep 12 & wait"}, false, func(string) {})
	if code == 0 || time.Since(start) > 4*time.Second {
		t.Fatal("timeout", code)
	}
}
func TestCaptureBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := capture{limit: 3, cancel: cancel}
	_, err := (writer{&c}).Write([]byte("abcd"))
	if err != errLimit || ctx.Err() == nil || c.String() != "abc" {
		t.Fatal(c.String(), err)
	}
	out, _, code := Run(t.Context(), 5*time.Second, "", "head", []string{"-c", "16777217", "/dev/zero"}, false, nil)
	if code == 0 || !strings.Contains(out, errLimit.Error()) {
		t.Fatal(code, len(out))
	}
}

func TestBoundedHelperOutput(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", "printf ab; printf cd >&2")
	if data, err := Output(cmd, 3, cancel, true); err != errLimit || data != nil {
		t.Fatal(data, err)
	}
}
