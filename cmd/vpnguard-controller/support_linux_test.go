package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserverOutput(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	var private bytes.Buffer
	writer := observationSink{dir, &private}
	for _, state := range []string{"online", "offline", "revoked"} {
		report := "{\"State\":\"" + state + "\",\"Progress\":{\"Stream\":\"sensitive\"},\"Live\":{\"Revision\":19,\"Latest\":[{\"Number\":43}],\"Rights\":{\"SetPool\":true,\"Queued\":2}}}\n"
		if _, e := writer.Write([]byte(report)); e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(filepath.Join(dir, "latest.json"))
		if e != nil || strings.Contains(string(b), "sensitive") || strings.Contains(string(b), "Latest") || strings.Contains(string(b), "\"SetPool\":true") || strings.Contains(string(b), "\"Queued\":2") != (state == "online") || !strings.HasSuffix(private.String(), report) {
			t.Fatal(e, string(b))
		}
	}
}
