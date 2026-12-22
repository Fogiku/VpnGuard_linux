package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestExternalAuditCheckpoint(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path, copyPath := filepath.Join(dir, "core.db"), filepath.Join(dir, "old.db")
	s := create(t, path)
	emit(t, s, "home", 1)
	first, err := s.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil || first.Sequence != 3 {
		t.Fatal(first, err)
	}
	if _, err := s.Backup(ctx, copyPath); err != nil {
		t.Fatal(err)
	}
	emit(t, s, "other", 1)
	head, err := s.NextAuditCheckpoint(ctx, first)
	if err != nil || head.Sequence != 6 || head.Digest == first.Digest {
		t.Fatal(head, err)
	}
	fork := first
	fork.Digest = head.Digest
	if got, err := s.NextAuditCheckpoint(ctx, fork); !errors.Is(err, ErrIntegrity) || got != (AuditCheckpoint{}) {
		t.Fatal(got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The old backup is internally consistent and accepts the old anchor.
	for _, check := range []struct {
		path   string
		anchor AuditCheckpoint
		ok     bool
	}{
		{copyPath, first, true}, {copyPath, head, false}, {path, head, true}, {path, first, true},
		{path, fork, false}, {path, AuditGenesis(), false}, {path, AuditCheckpoint{}, false},
	} {
		got, err := OpenAudited(ctx, check.path, check.anchor)
		if !check.ok {
			if got != nil || !errors.Is(err, ErrIntegrity) {
				t.Fatal(check, got, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(check, err)
		}
		if err := got.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditCheckpointRejectsBrokenSuffix(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	ctx := t.Context()
	emit(t, s, "home", 1)
	first, err := s.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	emit(t, s, "other", 1)
	if _, err := s.db.ExecContext(ctx, "UPDATE audit SET result='modified' WHERE sequence=4"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.NextAuditCheckpoint(ctx, first); !errors.Is(err, ErrIntegrity) || got != (AuditCheckpoint{}) {
		t.Fatal(got, err)
	}
}
