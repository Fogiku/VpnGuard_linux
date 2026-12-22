package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchema(t *testing.T) {
	v1, err := os.ReadFile("../../../docs/core-v2/contracts/storage.sql")
	if err != nil || !strings.HasPrefix(schema, string(v1)) {
		t.Fatal("schema diverged from storage.sql", err)
	}
	for _, change := range []string{"PRAGMA user_version=3", "DROP INDEX single_transition", "DELETE FROM streams"} {
		path := filepath.Join(t.TempDir(), "core?#.db")
		s, err := Create(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Create(t.Context(), path); !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		if _, err = s.db.Exec(change); err != nil {
			t.Fatal(err)
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err = Open(t.Context(), path); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("%s: %v", change, err)
		}
	}
}

func TestRestartRejectsLostReservationsAndAudit(t *testing.T) {
	for _, change := range []string{"DELETE FROM reservations", "UPDATE checkpoints SET body=x'00'", "UPDATE audit SET digest='damaged'", "DELETE FROM audit"} {
		path := filepath.Join(t.TempDir(), "core.db")
		s := create(t, path)
		accept(t, s)
		if _, err := s.db.Exec(change); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(t.Context(), path); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("%s: %v", change, err)
		}
	}
}
