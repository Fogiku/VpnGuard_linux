package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
)

// Each limit owns a different directory, receipt and lock. The only
// interfaces shared across executors are the recovery protocol and SQLite.
type independentLimit string

func (m independentLimit) local(ctx context.Context, write func(*os.File, multi.ResourceState) error) (multi.ResourceState, error) {
	var current multi.ResourceState
	dir, err := os.Open(string(m))
	if err != nil {
		return current, err
	}
	defer dir.Close()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return current, err
	}
	data, err := os.ReadFile(filepath.Join(dir.Name(), "state"))
	if err != nil {
		return current, err
	}
	if err = json.Unmarshal(data, &current); err != nil {
		return current, err
	}
	if err = ctx.Err(); err == nil && write != nil {
		err = write(dir, current)
	}
	return current, err
}

func (m independentLimit) Read(ctx context.Context) (multi.ResourceState, error) {
	return m.local(ctx, nil)
}

func (m independentLimit) CompareAndSwap(ctx context.Context, old, next multi.ResourceState, expires time.Time) error {
	_, err := m.local(ctx, func(dir *os.File, current multi.ResourceState) error {
		if current != old {
			return op.ErrConflict
		}
		f, err := os.CreateTemp(dir.Name(), ".new")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		if err = errors.Join(json.NewEncoder(f).Encode(next), f.Sync(), f.Close(), ctx.Err()); err != nil {
			return err
		}
		if !time.Now().Before(expires) {
			return op.ErrExpired
		}
		if err = os.Rename(f.Name(), filepath.Join(dir.Name(), "state")); err != nil {
			return err
		}
		return dir.Sync()
	})
	return err
}

type independentLab struct {
	path    string
	db      *store.Store
	record  op.Record
	probe   recovery.Probe
	members map[string]multi.Resource
}

func setupIndependent(t *testing.T, applied int) independentLab {
	t.Helper()
	ctx := t.Context()
	before := []multi.Limit{{Name: "a", Parallel: 1}, {Name: "b", Parallel: 2}, {Name: "c", Parallel: 3}}
	target := []multi.Limit{{Name: "a", Parallel: 4}, {Name: "b", Parallel: 5}, {Name: "c", Parallel: 6}}
	plan, err := multi.Plan("home", 2, 7, before, target)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "core.db")
	db, err := store.Create(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err = db.InitScope(ctx, "home", plan.Previous); err != nil {
		t.Fatal(err)
	}
	q := op.Request{Key: op.Key{Actor: "admin", Scope: "home", Token: "group"}, Candidate: plan.Target, Deadline: time.Now().Add(time.Minute)}
	r, created, err := db.Admit(ctx, q, plan)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	r, err = db.Advance(ctx, r.ID, op.Claim, op.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	g := independentLab{path: path, db: db, record: r, members: make(map[string]multi.Resource),
		probe: recovery.Probe{ID: r.ID, Scope: "home", Epoch: 7, Generation: 2, Resources: plan.Resources}}
	for i, old := range before {
		e := multi.Receipt{Name: old.Name, Scope: "home", Epoch: 7, Owner: multi.Writer, Actual: old.Parallel}
		if i < applied {
			e.ID, e.Generation, e.Step = r.ID, 2, multi.Applied
			e.Before, e.Target, e.Actual = old.Parallel, target[i].Parallel, target[i].Parallel
		}
		m := independentLimit(t.TempDir())
		b, err := json.Marshal(multi.ResourceState{Term: 1, Receipt: e})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(string(m), "state"), b, 0600); err != nil {
			t.Fatal(err)
		}
		g.members[old.Name] = m
	}
	return g
}

func (g independentLab) worker(t *testing.T, term uint64) *multi.Independent {
	t.Helper()
	w, err := multi.NewIndependent(g.db, g.record, term, g.members)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (g independentLab) recover(t *testing.T, term uint64) (recovery.Summary, error) {
	reader := multi.Reader{Scope: "home", Epoch: 7, Journal: g.db, Executor: g.worker(t, term)}
	return recovery.Recover(t.Context(), g.db, reader.Read)
}

func (g independentLab) state(t *testing.T, name string) multi.ResourceState {
	t.Helper()
	s, err := g.members[name].Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type interceptedLimit struct {
	multi.Resource
	swap func(context.Context, multi.ResourceState, multi.ResourceState, time.Time) error
}

func (m interceptedLimit) CompareAndSwap(ctx context.Context, old, next multi.ResourceState, until time.Time) error {
	return m.swap(ctx, old, next, until)
}

func TestIndependentHandoverFencesDelayedUndo(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	g := setupIndependent(t, 2)
	b := g.members["b"]
	sent, release := make(chan struct{}), make(chan struct{})
	g.members["b"] = interceptedLimit{b, func(ctx context.Context, old, next multi.ResourceState, until time.Time) error {
		if next.Step == multi.Undone {
			close(sent)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return b.CompareAndSwap(ctx, old, next, until)
	}}
	first := g.worker(t, 1)
	view, err := first.Seal(ctx, g.probe)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Undo(ctx, view, "b"); !errors.Is(err, op.ErrConflict) {
		t.Fatal("undo before cancellation", err)
	}
	if _, err = g.db.CancelPending(ctx, g.record); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- first.Undo(ctx, view, "b") }()
	select {
	case <-sent:
	case err := <-done:
		t.Fatal("no inverse dispatched", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Lose the reply just after the mutable tail commits the fence.
	lost := errors.New("lost reply")
	g.members["b"] = interceptedLimit{b, func(ctx context.Context, old, next multi.ResourceState, until time.Time) error {
		if err := b.CompareAndSwap(ctx, old, next, until); err != nil {
			return err
		}
		return lost
	}}
	if err = multi.HandoverRecovery(ctx, g.db, g.record, 1, g.members); !errors.Is(err, lost) {
		t.Fatal(err)
	}
	g.members["b"] = b
	if g.state(t, "a").Term != 1 || g.state(t, "b").Term != 2 || g.state(t, "c").Term != 1 {
		t.Fatal("mutable tail was not fenced first")
	}
	for _, term := range []uint64{1, 2} {
		if _, err := g.worker(t, term).Seal(ctx, g.probe); !errors.Is(err, op.ErrConflict) {
			t.Fatal("mixed group allowed", term, err)
		}
	}
	if err := g.db.Close(); err != nil {
		t.Fatal(err)
	}
	g.db, err = store.Open(ctx, g.path)
	if err != nil {
		t.Fatal(err)
	}
	defer g.db.Close()
	if err = multi.HandoverRecovery(ctx, g.db, g.record, 1, g.members); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; !errors.Is(err, op.ErrConflict) {
		t.Fatal("late old inverse", err)
	}
	if err := g.worker(t, 2).Undo(ctx, view, "b"); !errors.Is(err, op.ErrConflict) {
		t.Fatal("stale snapshot reused by successor", err)
	}
	if g.state(t, "b").Step != multi.Applied {
		t.Fatal("late effect")
	}
	if got, err := g.recover(t, 2); err != nil || got.Compensated != 1 {
		t.Fatal(got, err)
	}
	for i, name := range g.probe.Resources {
		s := g.state(t, name)
		if s.Term != 2 || !s.Sealed || s.Actual != uint16(i+1) || s.Epoch != 7 {
			t.Fatal(s)
		}
	}
}

func TestIndependentRecovery(t *testing.T) {
	for applied := range 4 {
		g := setupIndependent(t, applied)
		got, err := g.recover(t, 1)
		if err != nil || got.Checked != 1 || applied == 3 && got.Committed != 1 || applied < 3 && got.Compensated != 1 {
			t.Fatal(applied, got, err)
		}
	}
}

func TestIndependentUnexpectedState(t *testing.T) {
	for _, fault := range []string{"foreign", "epoch", "term", "third", "gap"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			g := setupIndependent(t, 2)
			if _, err := g.worker(t, 1).Seal(ctx, g.probe); err != nil {
				t.Fatal(err)
			}
			current := g.state(t, "c")
			bad := current
			switch fault {
			case "foreign":
				bad.Owner = "foreign"
			case "epoch":
				bad.Epoch++
			case "term":
				bad.Term += 2
			case "third":
				bad.Actual++
			case "gap":
				bad.Term++
			}
			if err := g.members["c"].CompareAndSwap(ctx, current, bad, time.Now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if err := multi.HandoverRecovery(ctx, g.db, g.record, 1, g.members); !errors.Is(err, op.ErrConflict) {
				t.Fatal(err)
			}
			if got, err := g.recover(t, 1); !errors.Is(err, recovery.ErrPending) || got.Unresolved != 1 {
				t.Fatal(got, err)
			}
			if pending, err := g.db.Get(ctx, g.record.ID); err != nil || pending.Phase != op.Recovery {
				t.Fatal(pending, err)
			}
			for _, name := range []string{"a", "b"} {
				s := g.state(t, name)
				if s.Term != 1 || s.Step != multi.Applied {
					t.Fatal("unexpected mutation", s)
				}
			}
		})
	}
}

func TestIndependentUndoWinsBeforeHandover(t *testing.T) {
	ctx := t.Context()
	g := setupIndependent(t, 2)
	w := g.worker(t, 1)
	view, err := w.Seal(ctx, g.probe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.db.CancelPending(ctx, g.record); err != nil {
		t.Fatal(err)
	}
	b := g.members["b"]
	g.members["b"] = interceptedLimit{b, func(ctx context.Context, old, next multi.ResourceState, until time.Time) error {
		// Commit the old inverse between the coordinator's last observation
		// and delivery of its first term change.
		if err := w.Undo(ctx, view, "b"); err != nil {
			t.Fatal(err)
		}
		return b.CompareAndSwap(ctx, old, next, until)
	}}
	if err := multi.HandoverRecovery(ctx, g.db, g.record, 1, g.members); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	g.members["b"] = b
	for _, name := range g.probe.Resources {
		if s := g.state(t, name); s.Term != 1 {
			t.Fatal(s)
		}
	}
	if s := g.state(t, "b"); s.Step != multi.Undone {
		t.Fatal(s)
	}
	if err := multi.HandoverRecovery(ctx, g.db, g.record, 1, g.members); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Seal(ctx, g.probe); !errors.Is(err, op.ErrConflict) {
		t.Fatal("old owner revived", err)
	}
	if got, err := g.recover(t, 2); err != nil || got.Compensated != 1 {
		t.Fatal(got, err)
	}
}

func TestIndependentReviewCannotCrossTerm(t *testing.T) {
	ctx := t.Context()
	g := setupIndependent(t, 2)
	if _, err := g.db.ResolvePending(ctx, g.record, op.Evidence{}); err != nil {
		t.Fatal(err)
	}
	rd := multi.Reader{Scope: "home", Epoch: 7, Journal: g.db, Executor: g.worker(t, 1)}
	prior, err := rd.Review(ctx, g.record.ID)
	if err != nil || prior.Decision().Action != multi.RequestCancel {
		t.Fatal(prior, err)
	}
	if err := multi.HandoverRecovery(ctx, g.db, g.record, 1, g.members); err != nil {
		t.Fatal(err)
	}
	rd.Executor = g.worker(t, 2)
	if _, err := rd.Resolve(ctx, prior, approveOnly(prior.Decision())); !errors.Is(err, op.ErrConflict) {
		t.Fatal("old review accepted", err)
	}
	fresh, err := rd.Review(ctx, g.record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if phase, err := rd.Resolve(ctx, fresh, approveOnly(fresh.Decision())); err != nil || phase != op.Compensating {
		t.Fatal(phase, err)
	}
}
