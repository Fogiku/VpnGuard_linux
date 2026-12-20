package store

import (
	"errors"
	"path/filepath"
	"testing"

	op "vpnguard/internal/core/operation"
)

func TestHistoryPages(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "history.db"))
	for _, test := range []struct {
		scope string
		after int64
		limit int
		want  error
	}{
		{"missing", 0, 1, op.ErrInvalid}, {"home", -1, 1, op.ErrInvalid},
		{"home", 0, 0, op.ErrInvalid}, {"home", 0, MaxBatch + 1, op.ErrInvalid},
		{"home", 1, 1, op.ErrConflict},
	} {
		if _, err := s.History(ctx, test.scope, test.after, test.limit); !errors.Is(err, test.want) {
			t.Fatal(test, err)
		}
	}
	for i := 1; i <= MaxBatch+1; i++ {
		emit(t, s, "home", i)
	}
	first, err := s.History(ctx, "home", 0, MaxBatch)
	if err != nil || len(first.Entries) != MaxBatch || first.Watermark != MaxBatch+1 {
		t.Fatal(len(first.Entries), first.Watermark, err)
	}
	e := first.Entries[0]
	if string(e.Previous) != "old" || string(e.Candidate) != "settings1" || string(e.Target) != "target1" || e.Reason != "verified" {
		t.Fatal(e)
	}
	last, err := s.History(ctx, "home", first.Entries[MaxBatch-1].Revision, MaxBatch)
	if err != nil || len(last.Entries) != 1 || last.Entries[0].Revision != MaxBatch+1 {
		t.Fatal(last, err)
	}
	end, err := s.History(ctx, "home", last.Watermark, MaxBatch)
	if err != nil || len(end.Entries) != 0 || end.Watermark != last.Watermark {
		t.Fatal(end, err)
	}
}

func TestHistoryRejectsInconsistentPublication(t *testing.T) {
	ctx := t.Context()
	for _, change := range []string{
		"UPDATE revisions SET actor='forged' WHERE revision=2",
		"UPDATE operations SET actor='forged' WHERE base_revision=1",
		"UPDATE revisions SET reason='rewritten' WHERE revision=2",
		"UPDATE revisions SET candidate_digest='invalid' WHERE revision=2",
		"UPDATE revisions SET created_utc='invalid' WHERE revision=2",
		"UPDATE revisions SET candidate_digest='invalid' WHERE scope='home' AND revision=0",
		"UPDATE operations SET plan_digest='invalid' WHERE base_revision=0",
		"UPDATE checkpoints SET body=x'00' WHERE operation_id=(SELECT id FROM operations WHERE base_revision=1)",
		"INSERT INTO revisions SELECT scope,revision+1,candidate_digest,actor,reason,created_utc FROM revisions WHERE revision=2",
	} {
		t.Run(change, func(t *testing.T) {
			s := create(t, filepath.Join(t.TempDir(), "history.db"))
			emit(t, s, "home", 1)
			emit(t, s, "home", 2)
			if _, err := s.db.ExecContext(ctx, change); err != nil {
				t.Fatal(err)
			}
			page, err := s.History(ctx, "home", 0, MaxBatch)
			if !errors.Is(err, ErrIntegrity) || len(page.Entries) != 0 || page.Watermark != 0 {
				t.Fatal(page, err)
			}
		})
	}
}

func TestHistoryChecksPlanAcrossPageBoundary(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "history.db"))
	emit(t, s, "home", 1)
	emit(t, s, "home", 2)
	// The requested operation and its publication still agree. Its claimed
	// previous plan must also match the end of the preceding page.
	if _, err := s.db.ExecContext(t.Context(), "UPDATE operations SET plan_digest='invalid' WHERE base_revision=0"); err != nil {
		t.Fatal(err)
	}
	if page, err := s.History(t.Context(), "home", 1, 1); !errors.Is(err, ErrIntegrity) || len(page.Entries) != 0 {
		t.Fatal(page, err)
	}
}
