package integration

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
)

type groupLab struct {
	*limitSimulator
	path      string
	q         op.Request
	plan      op.Plan
	old, next []multi.Limit
}

func limitsLab(t *testing.T, dir string) groupLab {
	t.Helper()
	init := dir == ""
	if init {
		dir = t.TempDir()
	}
	g := groupLab{limitSimulator: &limitSimulator{dir: dir}, path: filepath.Join(dir, "core.db"),
		old:  []multi.Limit{{Name: "a", Parallel: 1}, {Name: "b", Parallel: 2}, {Name: "c", Parallel: 3}},
		next: []multi.Limit{{Name: "a", Parallel: 4}, {Name: "b", Parallel: 5}, {Name: "c", Parallel: 6}}}
	var err error
	g.plan, err = multi.Plan("home", 2, 7, g.old, g.next)
	if err != nil {
		t.Fatal(err)
	}
	g.q = op.Request{Key: op.Key{Actor: "admin", Scope: "home", Token: "group"}, Candidate: g.plan.Target, Deadline: time.Now().Add(time.Minute)}
	if init {
		db, err := store.Create(t.Context(), g.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(db.InitScope(t.Context(), "home", g.plan.Previous), db.Close()); err != nil {
			t.Fatal(err)
		}
		err = g.locked(t.Context(), func(d *os.File) error {
			for i, l := range g.old {
				e := multi.Receipt{Name: l.Name, Scope: "home", Owner: multi.Writer, Epoch: 7, Actual: l.Parallel}
				if err := writeLimit(d, i, e); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func (g groupLab) open(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(t.Context(), g.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func (g groupLab) start(t *testing.T, db *store.Store, n int) op.Record {
	t.Helper()
	ctx := t.Context()
	r, created, err := db.Admit(ctx, g.q, g.plan)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	r, err = db.Advance(ctx, r.ID, op.Claim, op.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	g.cut("apply-none")
	for i := range n {
		if err := g.apply(ctx, r, i, g.old[i], g.next[i]); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (g groupLab) recover(t *testing.T, db *store.Store) (recovery.Summary, error) {
	rd := multi.Reader{Scope: "home", Epoch: 7, Journal: db, Executor: g.limitSimulator}
	return recovery.Recover(t.Context(), db, rd.Read)
}

func (g groupLab) crash(t *testing.T, point string) {
	t.Helper()
	c := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMultiRecoveryCrash$")
	c.Env = append(os.Environ(), "VG_MULTI_PATH="+g.dir, "VG_MULTI_POINT="+point)
	out, err := c.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 34 {
		t.Fatalf("%s: %v %s", point, err, out)
	}
}

func TestMultiRecoveryCrash(t *testing.T) {
	if dir := os.Getenv("VG_MULTI_PATH"); dir != "" {
		g := limitsLab(t, dir)
		g.fault = os.Getenv("VG_MULTI_POINT")
		db := g.open(t)
		if strings.HasPrefix(g.fault, "apply-") {
			g.start(t, db, 3)
			t.Fatal("missed apply fault")
		}
		if g.fault == "review-cancelled" {
			resumeReviewAndCrash(t, g, db)
		}
		t.Fatal(g.recover(t, db))
	}
	for count, cut := range []string{"apply-none", "apply-a", "apply-b", "apply-c"} {
		t.Run(cut, func(t *testing.T) {
			ctx := t.Context()
			g := limitsLab(t, "")
			g.crash(t, cut)
			db := g.open(t)
			grant, ok, err := db.Lookup(ctx, g.q)
			if err != nil || !ok || grant.Phase != op.Applying {
				t.Fatal(grant, ok, err)
			}
			if count == 2 {
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				for _, point := range []string{"seal-a", "before-undo", "undo-b", "undo-a"} {
					g.crash(t, point)
				}
				db = g.open(t)
				if r, err := db.Get(ctx, grant.ID); err != nil || !r.Cancelled || r.Phase != op.Compensating {
					t.Fatal(r, err)
				}
			}
			want := recovery.Summary{Checked: 1, Compensated: 1}
			phase := op.Compensated
			if count == 3 {
				want.Committed, want.Compensated, phase = 1, 0, op.Committed
			}
			if got, err := g.recover(t, db); err != nil || got != want {
				t.Fatal(got, err)
			}
			if got, err := g.recover(t, db); err != nil || got != (recovery.Summary{}) {
				t.Fatal(got, err)
			}
			r, created, err := db.Admit(ctx, g.q, g.plan)
			if err != nil || created || r.ID != grant.ID || r.Phase != phase {
				t.Fatal(r, created, err)
			}
			b, err := db.PolicyBatch(ctx, "home", 4)
			if err != nil || len(b.Events) != want.Committed || want.Committed == 1 && b.Events[0].ID != r.ID {
				t.Fatal(b, err)
			}
			h, err := db.LoadHead(ctx, "home", g.plan.Previous)
			if err != nil || h.Revision != int64(want.Committed) || h.Generation != int64(2+want.Compensated) {
				t.Fatal(h, err)
			}
			values := g.old
			if phase == op.Committed {
				values = g.next
			} else if !bytes.Equal(h.Target, g.plan.Previous) {
				t.Fatal(h)
			}
			err = g.locked(ctx, func(d *os.File) error {
				all, err := readLimits(d)
				if err != nil {
					return err
				}
				for i, e := range all {
					step := multi.Untouched
					if count == 3 {
						step = multi.Applied
					} else if i < count {
						step = multi.Undone
					}
					if e.ID != r.ID || e.Step != step || !e.Sealed || e.Actual != values[i].Parallel {
						t.Fatal(i, e)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if count < 3 {
				// Deliver the original grant for an untouched resource after recovery.
				if err := g.apply(ctx, grant, count, g.old[count], g.next[count]); !errors.Is(err, op.ErrConflict) {
					t.Fatal("late write", err)
				}
			}
		})
	}
}

func TestMultiRecoveryUncertain(t *testing.T) {
	for _, fault := range []string{"stale", "missing", "third", "gap", "bad-preimage", "transfer", "no-progress", "lost-verification"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			g := limitsLab(t, "")
			db := g.open(t)
			r := g.start(t, db, 2)
			g.fault = fault
			got, err := g.recover(t, db)
			if !errors.Is(err, recovery.ErrPending) || got.Unresolved != 1 {
				t.Fatal(got, err)
			}
			// Get cross-checks the complete reservation set against the checkpoint.
			if pending, err := db.Get(ctx, r.ID); err != nil || pending.Phase != op.Recovery {
				t.Fatal(pending, err)
			}
			if fault == "lost-verification" {
				if !slices.Equal(g.undos, []string{"b"}) {
					t.Fatal(g.undos)
				}
			} else if len(g.undos) != 0 {
				t.Fatal(g.undos)
			}
			if fault == "transfer" {
				return // an external owner is still authoritative
			}
			g.fault = "lost-reply"
			got, err = g.recover(t, db)
			if err != nil || got.Compensated != 1 || !slices.Equal(g.undos, []string{"b", "a"}) {
				t.Fatal(got, err, g.undos)
			}
		})
	}
}

func TestMultiRecoveryCancelledAfterAllWrites(t *testing.T) {
	g := limitsLab(t, "")
	db := g.open(t)
	r := g.start(t, db, 3)
	if _, err := db.CancelPending(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	got, err := g.recover(t, db)
	if err != nil || got.Compensated != 1 || !slices.Equal(g.undos, []string{"c", "b", "a"}) {
		t.Fatal(got, err, g.undos)
	}
}
