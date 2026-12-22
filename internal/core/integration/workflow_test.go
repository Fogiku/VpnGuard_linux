package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

func pool(n uint16) config.Settings { return config.Settings{Schema: 1, Parallel: n, TimeoutMS: 60} }

func newJournal(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Create(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err = s.InitScope(t.Context(), "home", profile.Normalized("home", pool(2))); err != nil {
		t.Fatal(err)
	}
	return s
}

func owner(t *testing.T, s workflow.Journal) *workflow.Coordinator {
	t.Helper()
	c, err := workflow.Open(t.Context(), s, "home", pool(2))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func command(t *testing.T, c *workflow.Coordinator, token string, next config.Settings) workflow.Command {
	t.Helper()
	req := config.Request{ExpectedRevision: c.Snapshot().Active.Number, Settings: next, Reason: "limit concurrency"}
	plan, err := c.Preview(req)
	if err != nil {
		t.Fatal(err)
	}
	return workflow.Command{Actor: "admin", Token: token, Request: req, Digest: plan.Digest, Epoch: 7, Deadline: time.Now().Add(time.Minute)}
}

func observed(s config.Settings) workflow.Reader {
	return func(_ context.Context, p recovery.Probe) (config.Settings, op.Evidence, error) {
		return s, freshFact(p, string(profile.Normalized(p.Scope, s))), nil
	}
}

func TestWorkflowReopensAcrossCommitAndCompensation(t *testing.T) {
	ctx := t.Context()
	s := newJournal(t, filepath.Join(t.TempDir(), "core.db"))
	if _, err := workflow.Open(ctx, s, "home", pool(1)); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal(err)
	}
	var revision uint64
	generation := int64(1)
	active := pool(2)
	for i := range 18 {
		c := owner(t, s)
		next := pool(uint16(3 + i))
		cmd := command(t, c, fmt.Sprint(i), next)
		bad := cmd
		bad.Digest = [32]byte{}
		if _, grant, err := c.Start(ctx, bad); grant || !errors.Is(err, config.ErrConflict) {
			t.Fatal(grant, err)
		}
		r, grant, err := c.Start(ctx, cmd)
		generation++
		if err != nil || !grant || r.Plan.Generation != generation || c.Snapshot().Active.Settings != active {
			t.Fatal(i, r, err)
		}
		if _, err = workflow.Open(ctx, s, "home", pool(2)); !errors.Is(err, store.ErrUnresolved) {
			t.Fatal(err)
		}
		if i%3 == 0 {
			if _, err = c.Cancel(ctx, r.ID); err != nil {
				t.Fatal(err)
			}
			if n, err := c.Check(ctx, r.ID, observed(next)); !errors.Is(err, config.ErrUnverified) || n.Phase != op.Recovery {
				t.Fatal(n, err)
			}
		}
		if i%3 != 1 {
			if n, err := c.Check(ctx, r.ID, observed(active)); err != nil || n.Phase != op.Compensated {
				t.Fatal(n, err)
			}
			generation++
		} else {
			if n, err := c.Check(ctx, r.ID, observed(next)); err != nil || n.Phase != op.Committed {
				t.Fatal(n, err)
			}
			active = next
			revision++
			if _, ok := c.Snapshot().ActiveState.Get(state.Applied); !ok {
				t.Fatal("missing verified state")
			}
		}
		for _, v := range []*workflow.Coordinator{c, owner(t, s)} {
			snap := v.Snapshot()
			d, ok := snap.Target.Get(state.Desired)
			if !ok || int64(d.Version.Generation) != generation || snap.Pending != nil || snap.Active.Settings != active || snap.Active.Number != revision {
				t.Fatal(i, snap)
			}
			cmd.Deadline = time.Now().Add(-time.Hour)
			prior, grant, err := v.Start(ctx, cmd)
			if err != nil || grant || prior.ID != r.ID || !prior.Terminal() || prior.Request.Reason != cmd.Request.Reason {
				t.Fatal(prior, grant, err)
			}
		}
		cmd.Request.Settings = pool(44)
		if _, grant, err := c.Start(ctx, cmd); grant || !errors.Is(err, op.ErrConflict) {
			t.Fatal(grant, err)
		}
	}
	b, err := s.PolicyBatch(ctx, "home", 64)
	if err != nil || uint64(len(b.Events)) != revision {
		t.Fatal(b, err)
	}
}

func TestWorkflowCancelDuringObservation(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")
	s := newJournal(t, path)
	c := owner(t, s)
	cmd := command(t, c, "change", pool(3))
	r, ok, err := c.Start(ctx, cmd)
	if err != nil || !ok {
		t.Fatal(err)
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := c.Check(ctx, r.ID, func(ctx context.Context, p recovery.Probe) (config.Settings, op.Evidence, error) {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return config.Settings{}, op.Evidence{}, ctx.Err()
			}
			return observed(pool(3))(ctx, p)
		})
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal(err)
	}
	if n, err := c.Cancel(ctx, r.ID); err != nil || !n.Cancelled || !c.Snapshot().Cancelling {
		t.Fatal(n, err)
	}
	close(release)
	if err = <-done; !errors.Is(err, op.ErrConflict) {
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
	for _, n := range []uint16{3, 2} {
		summary, err := recovery.Recover(ctx, s, func(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
			_, f, e := observed(pool(n))(ctx, p)
			return f, e
		})
		if n == 3 && (!errors.Is(err, recovery.ErrPending) || summary.Committed > 0) || n == 2 && (err != nil || summary.Compensated != 1) {
			t.Fatal(summary, err)
		}
	}
	c = owner(t, s)
	if c.Snapshot().Active.Number != 0 {
		t.Fatal("cancel lost")
	}
	if replay, grant, err := c.Start(ctx, cmd); err != nil || grant || !replay.Cancelled || replay.Phase != op.Compensated {
		t.Fatal(replay, err)
	}
}

type crashAfterCommit struct{ *store.Store }

func (s crashAfterCommit) ResolvePending(ctx context.Context, r op.Record, f op.Evidence) (op.Record, error) {
	n, err := s.Store.ResolvePending(ctx, r, f)
	if err == nil && n.Phase == op.Committed {
		os.Exit(17)
	}
	return n, err
}

func TestWorkflowCrashBeforeMemoryPublish(t *testing.T) {
	ctx := t.Context()
	const env = "VPNGUARD_TEST_WORKFLOW_CRASH"
	if path := os.Getenv(env); path != "" {
		c := owner(t, crashAfterCommit{newJournal(t, path)})
		r, grant, err := c.Start(ctx, command(t, c, "once", pool(5)))
		if err != nil || !grant {
			t.Fatal(err)
		}
		_, err = c.Check(ctx, r.ID, observed(pool(5)))
		t.Fatal("commit hook did not exit", err)
	}
	path := filepath.Join(t.TempDir(), "core.db")
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorkflowCrashBeforeMemoryPublish$")
	cmd.Env = append(os.Environ(), env+"="+path)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 17 {
		t.Fatalf("%v %s", err, output)
	}
	s, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := owner(t, s)
	snap := c.Snapshot()
	if snap.Active.Number != 1 || snap.Active.Settings != pool(5) || snap.Pending != nil {
		t.Fatal(snap)
	}
	for _, k := range []state.Kind{state.Observed, state.Applied, state.Runtime} {
		if _, ok := snap.ActiveState.Get(k); ok {
			t.Fatal("invented live evidence", k)
		}
	}
	prior, grant, err := c.Start(ctx, workflow.Command{Actor: "admin", Token: "once", Request: config.Request{Settings: pool(5)}})
	if err != nil || grant || prior.Phase != op.Committed {
		t.Fatal(prior, grant, err)
	}
	b, err := s.PolicyBatch(ctx, "home", 4)
	if err != nil || len(b.Events) != 1 || b.Events[0].ID != prior.ID {
		t.Fatal(b, err)
	}
}

func TestWorkflowRejectsUntrustedReadback(t *testing.T) {
	ctx := t.Context()
	s := newJournal(t, filepath.Join(t.TempDir(), "core.db"))
	c := owner(t, s)
	cmd := command(t, c, "change", pool(3))
	r, ok, err := c.Start(ctx, cmd)
	if err != nil || !ok {
		t.Fatal(err)
	}
	for _, problem := range []string{"cached", "inconsistent", "foreign", "unfenced", "failed"} {
		n, err := c.Check(ctx, r.ID, func(ctx context.Context, p recovery.Probe) (config.Settings, op.Evidence, error) {
			actual, f, err := observed(pool(3))(ctx, p)
			switch problem {
			case "cached":
				f.Recorded = r.Updated
			case "inconsistent":
				actual = pool(4)
			case "foreign":
				f.Epoch++
			case "unfenced":
				f.Fenced = false
			case "failed":
				err = errors.New("reader offline")
			}
			return actual, f, err
		})
		if err == nil || n.Phase != op.Recovery || c.Snapshot().Active.Number != 0 {
			t.Fatal(problem, n, err)
		}
		if prior, grant, err := c.Start(ctx, cmd); err != nil || grant || prior.ID != r.ID {
			t.Fatal(problem, prior, err)
		}
	}
	if n, err := c.Check(ctx, r.ID, observed(pool(3))); err != nil || n.Phase != op.Committed {
		t.Fatal(n, err)
	}
}
