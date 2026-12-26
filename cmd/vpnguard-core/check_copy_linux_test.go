//go:build corepilot

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"vpnguard/internal/core/store"
)

func TestPilotCopy(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.db")
	s, err := store.Create(ctx, filepath.Join(dir, "main.db"))
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := s.Backup(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	v3 := filepath.Join(dir, "v3.db")
	current, err := store.MigrateCopy(ctx, path, v3, receipt)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path    string
		version int
		receipt store.Receipt
	}{{path, 2, receipt}, {v3, 3, current}} {
		var out bytes.Buffer
		if err := checkCopy(ctx, tc.path, &out); err != nil {
			t.Fatal(err)
		}
		expected := fmt.Sprintf("vpnguard.core-copy.v1 %d %d %s 0 %s\n", tc.version, tc.receipt.Bytes, tc.receipt.SHA256, store.AuditGenesis().Digest)
		if out.String() != expected {
			t.Fatal("wrong summary")
		}
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"-wal", []byte("unexpected"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v3, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"relative", alias, path, v3} {
		var out bytes.Buffer
		if err := checkCopy(ctx, input, &out); err == nil || out.Len() != 0 {
			t.Fatal("unsafe input accepted", input)
		}
	}
}
