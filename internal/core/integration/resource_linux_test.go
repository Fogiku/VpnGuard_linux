package integration

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"vpnguard/internal/core/disklimit"
	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
)

func diskLab(t *testing.T) (independentLab, map[string]string) {
	t.Helper()
	ctx := t.Context()
	g := independentLab{path: filepath.Join(t.TempDir(), "core.db"), members: map[string]multi.Resource{}}
	plan, err := multi.Plan("home", 2, 7, []multi.Limit{{Name: "a", Parallel: 2}, {Name: "b", Parallel: 3}}, []multi.Limit{{Name: "a", Parallel: 5}, {Name: "b", Parallel: 6}})
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Create(ctx, g.path)
	if err != nil {
		t.Fatal(err)
	}
	g.db = db
	t.Cleanup(func() { db.Close() })
	if err := db.InitScope(ctx, "home", plan.Previous); err != nil {
		t.Fatal(err)
	}
	q := op.Request{Key: op.Key{Actor: "admin", Scope: "home", Token: "disk"}, Candidate: plan.Target, Deadline: time.Now().Add(time.Minute)}
	r, created, err := db.Admit(ctx, q, plan)
	if err != nil || !created {
		t.Fatal(err)
	}
	dirs := map[string]string{}
	for _, name := range plan.Resources {
		d := t.TempDir()
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
		m, err := disklimit.Provision(ctx, d, db, r.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.Apply(ctx); !errors.Is(err, op.ErrConflict) {
			t.Fatal("unclaimed", err)
		}
		if _, err = disklimit.Provision(ctx, d, db, r.ID, name); !errors.Is(err, os.ErrExist) {
			t.Fatal("replaced existing resource", err)
		}
		g.members[name], dirs[name] = m, d
	}
	g.record, err = db.Advance(ctx, r.ID, op.Claim, op.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	g.probe = recovery.Probe{ID: r.ID, Scope: "home", Epoch: 7, Generation: 2, Resources: plan.Resources}
	return g, dirs
}

func TestDiskResourceHandover(t *testing.T) {
	g, dirs := diskLab(t)
	ctx := t.Context()
	a := g.members["a"].(*disklimit.Resource)
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dirs["a"], "reserve"))
	if err != nil || info.Size() != 5*4096 || info.Sys().(*syscall.Stat_t).Blocks < 5*8 {
		t.Fatal(info, err)
	}
	if _, err := g.worker(t, 1).Seal(ctx, g.probe); err != nil {
		t.Fatal(err)
	}
	before := g.state(t, "a")
	undo := before
	undo.Step, undo.Actual = multi.Undone, undo.Before
	if err := a.CompareAndSwap(ctx, before, undo, time.Now().Add(time.Minute)); !errors.Is(err, op.ErrConflict) {
		t.Fatal("undo before cancellation", err)
	}
	if _, err := g.db.CancelPending(ctx, g.record); err != nil {
		t.Fatal(err)
	}
	if err := a.CompareAndSwap(ctx, before, undo, time.Now().Add(-time.Second)); !errors.Is(err, op.ErrExpired) {
		t.Fatal("expired", err)
	}
	if err := multi.HandoverRecovery(ctx, g.db, g.record, 1, g.members); err != nil {
		t.Fatal(err)
	}
	if err := a.CompareAndSwap(ctx, before, undo, time.Now().Add(time.Minute)); !errors.Is(err, op.ErrConflict) {
		t.Fatal("late inverse", err)
	}
	if err := g.members["b"].(*disklimit.Resource).Apply(ctx); !errors.Is(err, op.ErrConflict) {
		t.Fatal("late forward", err)
	}
	if err := g.db.Close(); err != nil {
		t.Fatal(err)
	}
	g.db, err = store.Open(ctx, g.path)
	if err != nil {
		t.Fatal(err)
	}
	defer g.db.Close()
	for name, d := range dirs {
		g.members[name], err = disklimit.Open(ctx, d, g.db, g.record.ID, name)
		if err != nil {
			t.Fatal(err)
		}
	}
	if got, err := g.recover(t, 2); err != nil || got.Compensated != 1 {
		t.Fatal(got, err)
	}
	if s := g.state(t, "a"); s.Term != 2 || s.Step != multi.Undone || s.Actual != 2 {
		t.Fatal(s)
	}
	info, err = os.Stat(filepath.Join(dirs["a"], "reserve"))
	if err != nil || info.Size() != 2*4096 {
		t.Fatal(info, err)
	}
}

func TestDiskResourceConcurrentApply(t *testing.T) {
	g, dirs := diskLab(t)
	ctx := t.Context()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		wg.Go(func() {
			a, err := disklimit.Open(ctx, dirs["a"], g.db, g.record.ID, "a")
			if err == nil {
				err = a.Apply(ctx)
			}
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, op.ErrConflict) && !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatal(err)
		}
	}
	if winners != 1 {
		t.Fatal(winners)
	}
	if err := g.members["b"].(*disklimit.Resource).Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := g.recover(t, 1); err != nil || got.Committed != 1 {
		t.Fatal(got, err)
	}
}

func TestDiskResourceDrift(t *testing.T) {
	for _, fault := range []string{"allocation", "sparse", "xattr", "link", "missing"} {
		t.Run(fault, func(t *testing.T) {
			g, dirs := diskLab(t)
			ctx := t.Context()
			if err := g.members["a"].(*disklimit.Resource).Apply(ctx); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dirs["b"], "reserve")
			var err error
			switch fault {
			case "allocation":
				err = os.Truncate(file, 4096)
			case "sparse":
				err = os.Truncate(file, 0)
				if err == nil {
					err = os.Truncate(file, 3*4096)
				}
			case "xattr":
				err = syscall.Removexattr(file, "user.vpnguard.limit.v1")
			case "link":
				err = os.Link(file, file+".other")
			case "missing":
				err = os.Remove(file)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := disklimit.Open(ctx, dirs["b"], g.db, g.record.ID, "b"); err == nil {
				t.Fatal("accepted drift")
			}
			if got, err := g.recover(t, 1); !errors.Is(err, recovery.ErrPending) || got.Unresolved != 1 {
				t.Fatal(got, err)
			}
			if s := g.state(t, "a"); s.Sealed || s.Actual != 5 {
				t.Fatal("mutated peer", s)
			}
		})
	}
}
