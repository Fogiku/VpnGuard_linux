package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDependencyIntegrityBaseline(t *testing.T) {
	file := filepath.Join(t.TempDir(), "component")
	if err := os.WriteFile(file, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	const known = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	sum, err := dependencyDigest(file)
	if err != nil || sum != known || integrityResult(known, sum) != "match" {
		t.Fatalf("unexpected hash: %s, %v", sum, err)
	}
	if err := os.WriteFile(file, []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	if sum, err = dependencyDigest(file); err != nil || integrityResult(known, sum) != "mismatch" {
		t.Fatalf("modified component was not detected: %v", err)
	}
	if err := validateDependencyBaseline(map[string]dependencyBaseline{"wireguard-tools": {Version: "v1.0.20210914", SHA256: known}}); err != nil {
		t.Fatal(err)
	}
	if err := validateDependencyBaseline(map[string]dependencyBaseline{"/tmp/component": {SHA256: known}}); err == nil {
		t.Fatal("baseline accepted an arbitrary path")
	}
}
