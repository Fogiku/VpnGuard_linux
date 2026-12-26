//go:build corepilot

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestPilotInventoryCopy(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", base)
	if parsePilot([]string{"--pilot-check-profiles"}) == nil || parsePilot([]string{"--pilot-check-profiles", "unexpected"}) != nil {
		t.Fatal("command syntax")
	}
	names := make([]string, 65)
	for i := range names {
		names[i] = fmt.Sprintf("private-%02d", 64-i)
	}
	many, _ := json.Marshal(names)
	for _, raw := range []string{"[]", "null", "[1]", `["private","private"]`, `["../private"]`, `["private"] {}`, strings.Repeat(" ", 8192) + `["private"]`, string(many)} {
		var out bytes.Buffer
		if err := checkProfiles(t.Context(), strings.NewReader(raw), &out); err != errProfileCopy || out.Len() != 0 {
			t.Fatal("invalid inventory", err)
		}
	}
	raw, _ := json.Marshal(names[:64])
	var out bytes.Buffer
	err := checkProfiles(t.Context(), bytes.NewReader(raw), &out)
	if err != nil || out.String() != fmt.Sprintf("vpnguard.profile-copy.v1 64 %x\n", sha256.Sum256(raw)) {
		t.Fatal(err, out.String())
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatal("temporary state retained", err)
	}
}
