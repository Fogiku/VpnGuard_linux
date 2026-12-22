package integration

import (
	"errors"
	"math"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

func commitHistory(t *testing.T, c *workflow.Coordinator, cmd workflow.Command) op.Record {
	t.Helper()
	r, grant, err := c.Start(t.Context(), cmd)
	if err != nil || !grant {
		t.Fatal(grant, err)
	}
	r, err = c.Check(t.Context(), r.ID, observed(cmd.Request.Settings))
	if err != nil || r.Phase != op.Committed {
		t.Fatal(r, err)
	}
	return r
}

func TestHistoryRestartReplayAndIsolation(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "history.db")
	s := newJournal(t, path)
	if err := s.InitScope(ctx, "office", profile.Normalized("office", pool(10))); err != nil {
		t.Fatal(err)
	}
	office := func(s *store.Store) *workflow.Coordinator {
		c, err := workflow.Open(ctx, s, "office", pool(10))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	home, work := owner(t, s), office(s)
	first := command(t, home, "shared-token", pool(4))
	first.Actor = "operator-a"
	first.Request.Reason = "operator-b requested more workers"
	accepted := commitHistory(t, home, first)
	other := command(t, work, first.Token, pool(12))
	other.Actor = first.Actor
	commitHistory(t, work, other)
	undo := command(t, home, "cancel", pool(5))
	r, grant, err := home.Start(ctx, undo)
	if err != nil || !grant {
		t.Fatal(grant, err)
	}
	page, err := home.History(ctx, 0, 2)
	if err != nil || len(page.Entries) != 1 || page.Watermark != 1 {
		t.Fatal(page, err)
	}
	if _, err = home.Cancel(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if r, err = home.Check(ctx, r.ID, observed(pool(4))); err != nil || r.Phase != op.Compensated {
		t.Fatal(r, err)
	}
	next := pool(6)
	next.TimeoutMS = 90
	second := command(t, home, "second", next)
	commitHistory(t, home, second)
	if err = s.Acknowledge(ctx, store.Event{ID: accepted.ID, Scope: "home", Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	home, work = owner(t, s), office(s)
	first.Request.Reason = "rewrite on replay"
	first.Deadline = time.Now().Add(-time.Hour)
	if prior, grant, err := home.Start(ctx, first); err != nil || grant || prior.ID != accepted.ID {
		t.Fatal(prior, grant, err)
	}
	a, err := home.History(ctx, 0, 1)
	if err != nil || len(a.Entries) != 1 || a.Watermark != 2 || a.Entries[0] != page.Entries[0] {
		t.Fatal(a, err)
	}
	e := a.Entries[0]
	if e.Revision != 1 || e.Change.Plan.Digest != first.Digest || e.Change.Actor != first.Actor || e.Change.Reason != accepted.Request.Reason || e.CommittedUTC != accepted.Updated {
		t.Fatal(e)
	}
	b, err := home.History(ctx, e.Revision, 2)
	if err != nil || len(b.Entries) != 1 || b.Entries[0].Revision != 2 || b.Entries[0].Change.Plan.Digest != second.Digest {
		t.Fatal(b, err)
	}
	want := []config.Difference{{Field: "parallel", Before: 4, After: 6}, {Field: "timeoutMs", Before: 60, After: 90}}
	if got := b.Entries[0].Change.Plan.Diff(); !slices.Equal(got, want) {
		t.Fatal(got)
	}
	w, err := work.History(ctx, 0, 2)
	if err != nil || w.Watermark != 1 || len(w.Entries) != 1 || w.Entries[0].Change.Plan.Scope != "office" || w.Entries[0].Change.Plan.Next != pool(12) {
		t.Fatal(w, err)
	}
	if _, err := home.History(ctx, math.MaxUint64, 1); !errors.Is(err, config.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestHistoryRestoreRequiresNormalAdmissionAndReadback(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "history.db")
	s := newJournal(t, path)
	c := owner(t, s)
	commitHistory(t, c, command(t, c, "first", pool(3)))
	commitHistory(t, c, command(t, c, "second", pool(4)))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c = owner(t, s)
	for _, test := range []struct {
		source, expected uint64
		reason           string
		want             error
	}{
		{0, 1, "stale", config.ErrConflict}, {2, 2, "current", config.ErrConflict},
		{3, 2, "future", config.ErrConflict}, {1, 2, " ", config.ErrInvalid},
	} {
		if _, _, err := c.PreviewRestore(ctx, test.source, test.expected, test.reason); !errors.Is(err, test.want) {
			t.Fatal(test, err)
		}
	}
	initial, baselinePlan, err := c.PreviewRestore(ctx, 0, 2, "return to baseline")
	if err != nil || initial.Settings != pool(2) || baselinePlan.Base.Number != 2 {
		t.Fatal(initial, baselinePlan, err)
	}
	req, plan, err := c.PreviewRestore(ctx, 1, 2, "restore first revision")
	if err != nil || req.Settings != pool(3) || req.ExpectedRevision != 2 || plan.Base != c.Snapshot().Active || c.Snapshot().Pending != nil {
		t.Fatal(req, plan, err)
	}
	restore := workflow.Command{Actor: "new-operator", Token: "restore", Epoch: 8, Deadline: time.Now().Add(time.Minute), Request: req, Digest: plan.Digest}
	r, grant, err := c.Start(ctx, restore)
	if err != nil || !grant || c.Snapshot().Active.Number != 2 {
		t.Fatal(grant, err)
	}
	if _, _, err := c.PreviewRestore(ctx, 0, 2, "another"); !errors.Is(err, config.ErrConflict) {
		t.Fatal(err)
	}
	if n, err := c.Check(ctx, r.ID, observed(pool(7))); !errors.Is(err, config.ErrUnverified) || n.Phase != op.Recovery || c.Snapshot().Active.Number != 2 {
		t.Fatal(n, err)
	}
	if n, err := c.Check(ctx, r.ID, observed(req.Settings)); err != nil || n.Phase != op.Committed {
		t.Fatal(n, err)
	}
	page, err := c.History(ctx, 2, 1)
	if err != nil || len(page.Entries) != 1 || page.Watermark != 3 || page.Entries[0].Change != (config.Change{Plan: plan, Actor: restore.Actor, Reason: req.Reason}) {
		t.Fatal(page, err)
	}
	if _, _, err := c.PreviewRestore(ctx, 1, 3, "same settings"); !errors.Is(err, config.ErrUnchanged) {
		t.Fatal(err)
	}
	restore.Request, restore.Digest, restore.Token = initial, baselinePlan.Digest, "stale-restore"
	if _, grant, err := c.Start(ctx, restore); grant || !errors.Is(err, config.ErrConflict) {
		t.Fatal(grant, err)
	}
}

func TestHistoryRejectsUnusablePoolCheckpoints(t *testing.T) {
	for _, test := range []struct{ candidate, target string }{
		{"probe-pool/1/other/4/60", "probe-pool/1/other/4/60"},
		{"probe-pool/1/home/4/60", "probe-pool/1/home/5/60"},
		{"probe-pool/1/home/65/60", "probe-pool/1/home/65/60"},
		{"probe-pool/1/home/04/60", "probe-pool/1/home/04/60"},
	} {
		t.Run(test.target, func(t *testing.T) {
			ctx := t.Context()
			s := newJournal(t, filepath.Join(t.TempDir(), "history.db"))
			c := owner(t, s)
			q := op.Request{Key: op.Key{Actor: "admin", Scope: "home", Token: "seed"}, Candidate: []byte(test.candidate), Deadline: time.Now().Add(time.Minute)}
			p := op.Plan{Generation: 2, Epoch: 1, Previous: profile.Normalized("home", pool(2)), Target: []byte(test.target), Resources: []string{"probe-pool/home"}}
			r, ok, err := s.Admit(ctx, q, p)
			if err != nil || !ok {
				t.Fatal(err)
			}
			if _, err = s.Advance(ctx, r.ID, op.Claim, op.Evidence{}); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			f := op.Evidence{ID: r.ID, Epoch: p.Epoch, Generation: p.Generation, Digest: op.Digest(p.Target), Fenced: true, Verified: true, Recorded: now, Expires: q.Deadline}
			if n, err := s.Advance(ctx, r.ID, op.Resolve, f); err != nil || n.Phase != op.Committed {
				t.Fatal(n, err)
			}
			if page, err := c.History(ctx, 0, 1); !errors.Is(err, store.ErrIntegrity) || len(page.Entries) != 0 {
				t.Fatal(page, err)
			}
			if _, _, err := c.PreviewRestore(ctx, 0, 1, "restore"); !errors.Is(err, store.ErrIntegrity) {
				t.Fatal(err)
			}
		})
	}
}
