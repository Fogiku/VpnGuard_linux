//go:build corepilot

package main

import (
	"path/filepath"
	"testing"
)

func TestRuntimeFleetCLI(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fleet")
	for _, args := range [][]string{
		{"--pilot-fleet-init", root},
		{"--pilot-fleet", root, "other"},
		{"--pilot-fleet-set", root, "0", "4", "50", "one"},
		{"--pilot-fleet-set", root, "home", "0", "65536", "50", "one"},
	} {
		if parsePilot(args) != nil {
			t.Fatal(args)
		}
	}
	for _, args := range [][]string{
		{"--pilot-fleet-init", root, "home", "office"},
		{"--pilot-fleet-set", root, "office", "0", "4", "50", "one"},
		{"--pilot-fleet-set", root, "home", "0", "5", "50", "one"},
	} {
		cmd := parsePilot(args)
		if cmd == nil {
			t.Fatal(args)
		}
		if err := cmd(t.Context()); err != nil {
			t.Fatal(args, err)
		}
	}
	if parsePilot([]string{"--pilot-fleet", root}) == nil {
		t.Fatal("missing fleet command")
	}
}
