package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"vpnguard/internal/core/disklimit"
	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
)

// All profiles share one SQLite journal. Each resource has a different Linux
// directory, lock, allocation and receipt. The file states outlive the journal
// connection and are deliberately NOT restored from the database backup.
type diskRecoveryGroup struct {
	record  op.Record
	dirs    map[string]string
	applied int
}

func seedDiskRecoveryGroup(t *testing.T, db *store.Store, index int) diskRecoveryGroup {
	t.Helper()
	ctx := t.Context()
	scope := fmt.Sprintf("profile-%02d", index)
	g := diskRecoveryGroup{dirs: make(map[string]string), applied: index % 4}
	var before, target []multi.Limit
	for i := range 3 {
		name := fmt.Sprintf("%s-%d", scope, i)
		before = append(before, multi.Limit{Name: name, Parallel: 1})
		target = append(target, multi.Limit{Name: name, Parallel: 2})
		g.dirs[name] = t.TempDir()
		if err := os.Chmod(g.dirs[name], 0700); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := multi.Plan(scope, 2, int64(index+1), before, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.InitScope(ctx, scope, plan.Previous); err != nil {
		t.Fatal(err)
	}
	q := op.Request{Key: op.Key{Actor: "admin", Scope: scope, Token: "shared-token"}, Candidate: plan.Target, Deadline: time.Now().Add(10 * time.Minute)}
	r, created, err := db.Admit(ctx, q, plan)
	if err != nil || !created {
		t.Fatal(scope, created, err)
	}
	var resources []*disklimit.Resource
	for _, name := range plan.Resources {
		m, err := disklimit.Provision(ctx, g.dirs[name], db, r.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		resources = append(resources, m)
	}
	g.record, err = db.Advance(ctx, r.ID, op.Claim, op.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range resources[:g.applied] {
		if err := m.Apply(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func TestRecoveryFleetDiskGroups(t *testing.T) {
	ctx := t.Context()
	db, err := store.Create(ctx, filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	groups := make(map[string]diskRecoveryGroup)
	for i := range pilot.MaxProfiles {
		g := seedDiskRecoveryGroup(t, db, i)
		groups[g.record.Request.Scope] = g
	}
	const stalled = "profile-02"
	var held *os.File
	read := func(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
		g := groups[p.Scope]
		members := make(map[string]multi.Resource)
		for i, name := range g.record.Plan.Resources {
			m, err := disklimit.Open(ctx, g.dirs[name], db, g.record.ID, name)
			if err != nil {
				return op.Evidence{}, err
			}
			members[name] = m
			if p.Scope == stalled && i == 1 && held == nil {
				// Lose the reply after the first inverse is durable. Also
				// prevent independent verification until after restore.
				members[name] = interceptedLimit{m, func(ctx context.Context, old, next multi.ResourceState, until time.Time) error {
					if err := m.CompareAndSwap(ctx, old, next, until); err != nil {
						return err
					}
					if next.Step != multi.Undone {
						return nil
					}
					dir, err := os.Open(g.dirs[name])
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { dir.Close() })
					if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
						t.Fatal(err)
					}
					held = dir
					return errors.New("lost rollback acknowledgement")
				}}
			}
		}
		w, err := multi.NewIndependent(db, g.record, 1, members)
		if err != nil {
			return op.Evidence{}, err
		}
		rd := multi.Reader{Scope: g.record.Request.Scope, Epoch: g.record.Plan.Epoch, Journal: db, Executor: w}
		return rd.Read(ctx, p)
	}
	want := recovery.Summary{Checked: 64, Committed: 16, Compensated: 47, Unresolved: 1, ReadErrors: 1}
	if got, err := recovery.Recover(ctx, db, read); !errors.Is(err, recovery.ErrPending) || got != want || held == nil {
		t.Fatal(got, err)
	}
	pending, err := db.Get(ctx, groups[stalled].record.ID)
	if err != nil || !pending.Cancelled || pending.Phase != op.Recovery {
		t.Fatal(pending, err)
	}
	anchor, err := db.NextAuditCheckpoint(ctx, store.AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		if got, err := recovery.Recover(ctx, db, read); !errors.Is(err, recovery.ErrPending) || got != (recovery.Summary{Checked: 1, Unresolved: 1, ReadErrors: 1}) {
			t.Fatal(got, err)
		}
	}
	if next, err := db.NextAuditCheckpoint(ctx, anchor); err != nil || next != anchor {
		t.Fatal("failed reads grew audit", next, err)
	}
	snapshot := filepath.Join(t.TempDir(), "backup.db")
	receipt, err := db.Backup(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored.db")
	if err = store.RestoreCopy(ctx, snapshot, restored, receipt); err != nil {
		t.Fatal(err)
	}
	db, err = store.OpenAudited(ctx, restored, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = held.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := recovery.Recover(ctx, db, read); err != nil || got != (recovery.Summary{Checked: 1, Compensated: 1}) {
		t.Fatal(got, err)
	}
	if got, err := recovery.Recover(ctx, db, read); err != nil || got != (recovery.Summary{}) {
		t.Fatal("repeat", got, err)
	}
	for scope, g := range groups {
		r := g.record
		phase, events, actual := op.Compensated, 0, uint16(1)
		if g.applied == 3 {
			phase, events, actual = op.Committed, 1, 2
		}
		got, created, err := db.Admit(ctx, r.Request, r.Plan)
		if err != nil || created || got.ID != r.ID || got.Phase != phase {
			t.Fatal("replay", scope, got, err)
		}
		b, err := db.PolicyBatch(ctx, scope, 4)
		if err != nil || len(b.Events) != events || events == 1 && (b.Events[0].ID != r.ID || b.Events[0].Scope != scope) {
			t.Fatal("events", scope, b, err)
		}
		for i, name := range r.Plan.Resources {
			m, err := disklimit.Open(ctx, g.dirs[name], db, r.ID, name)
			if err != nil {
				t.Fatal(err)
			}
			state, err := m.Read(ctx)
			step := multi.Untouched
			if g.applied == 3 {
				step = multi.Applied
			} else if i < g.applied {
				step = multi.Undone
			}
			if err != nil || !state.Sealed || state.Step != step || state.Actual != actual || state.Scope != scope || state.ID != r.ID {
				t.Fatal(name, state, err)
			}
		}
	}
}

// Simulate the last precommit time check expiring for one observation.
type staleAtCommit struct {
	*store.Store
	first string
}

func (s staleAtCommit) ResolvePending(ctx context.Context, r op.Record, fact op.Evidence) (op.Record, error) {
	if r.ID == s.first && fact != (op.Evidence{}) {
		return op.Record{}, op.ErrExpired
	}
	return s.Store.ResolvePending(ctx, r, fact)
}

func TestRecoveryContinuesAfterExpiredPublication(t *testing.T) {
	ctx := t.Context()
	db, err := store.Create(ctx, filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seedRecovery(t, db, 0)
	seedRecovery(t, db, 2)
	ids, err := db.Pending(ctx, "")
	if err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}
	read := func(_ context.Context, p recovery.Probe) (op.Evidence, error) { return freshFact(p, "new"), nil }
	want := recovery.Summary{Checked: 2, Unresolved: 1, Committed: 1}
	if got, err := recovery.Recover(ctx, staleAtCommit{db, ids[0]}, read); !errors.Is(err, recovery.ErrPending) || got != want {
		t.Fatal(got, err)
	}
	if r, err := db.Get(ctx, ids[0]); err != nil || r.Phase != op.Recovery {
		t.Fatal(r, err)
	}
	if got, err := recovery.Recover(ctx, db, read); err != nil || got != (recovery.Summary{Checked: 1, Committed: 1}) {
		t.Fatal(got, err)
	}
}
