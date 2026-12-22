package store

import (
	"errors"
	"path/filepath"
	"testing"

	op "vpnguard/internal/core/operation"
)

func TestLoadHeadRequiresConsistentPublication(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	q, p := inputs()
	q.Reason = "test capacity"
	r, created, err := s.Admit(ctx, q, p)
	if err != nil || !created {
		t.Fatal(err)
	}
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	move(t, s, r.ID, op.Resolve, fact(r, 3, p.Target), 4, op.Committed)
	count(t, s, "SELECT count(*) FROM revisions WHERE revision=1 AND actor='admin' AND reason='test capacity'", 1)
	h, err := s.LoadHead(ctx, "home", nil)
	if err != nil || string(h.Target) != "new" || h.Generation != 1 || h.Revision != 1 {
		t.Fatal(h, err)
	}
	if _, err = s.db.Exec("UPDATE revisions SET candidate_digest='invalid' WHERE scope='home' AND revision=1"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LoadHead(ctx, "home", nil); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	h, err = s.LoadHead(ctx, "other", p.Previous)
	if err != nil || string(h.Target) != "old" || h.Revision != 0 {
		t.Fatal(h, err)
	}
}
