package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEnableIngressBootGuard(t *testing.T) {
	show := "systemctl show -p LoadState --value " + ingressGuardUnit
	enable := "systemctl enable " + ingressGuardUnit
	reload := "systemctl daemon-reload"
	for _, tc := range []struct {
		name, state, existing, fail string
		calls                       []string
		wantErr                     bool
	}{
		{"binary-only upgrade", "not-found", "", "", []string{show, reload, enable}, false},
		{"interrupted installation", "not-found", string(ingressGuardUnitFile), "", []string{show, reload, enable}, false},
		{"local unit", "loaded", "local", "", []string{show, enable}, false},
		{"masked", "masked", "", "", []string{show}, true},
		{"local file not loaded", "not-found", "local", "", []string{show}, true},
		{"reload failed", "not-found", "", reload, []string{show, reload}, true},
		{"enable failed", "loaded", "local", enable, []string{show, enable}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, ingressGuardUnit)
			if tc.existing != "" {
				if err := os.WriteFile(path, []byte(tc.existing), 0644); err != nil {
					t.Fatal(err)
				}
			}
			var calls []string
			err := enableIngressBootGuard(dir, func(name string, args ...string) (string, int) {
				line := name + " " + strings.Join(args, " ")
				calls = append(calls, line)
				if line == tc.fail {
					return "failed", 1
				}
				if line == show {
					return tc.state, 0
				}
				return "", 0
			})
			if (err != nil) != tc.wantErr || !slices.Equal(calls, tc.calls) {
				t.Fatalf("calls=%v err=%v", calls, err)
			}
			got, err := os.ReadFile(path)
			if tc.state == "masked" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected unit file: %v", err)
				}
				return
			}
			want := ingressGuardUnitFile
			if tc.existing != "" {
				want = []byte(tc.existing)
			}
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("wrong unit on disk: %v", err)
			}
		})
	}
}
