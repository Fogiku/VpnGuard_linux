package integration

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

func lab(t *testing.T) (pilot.Options, simulator.Pool) {
	t.Helper()
	dir, other := t.TempDir(), t.TempDir()
	for _, p := range []string{dir, other} {
		if err := os.Chmod(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := newJournal(t, filepath.Join(dir, string(store.Original)))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Select(t.Context(), dir, "", store.Original); err != nil {
		t.Fatal(err)
	}
	p := simulator.Pool{Directory: other}
	if err := p.Init(t.Context(), "home", 7, pool(2)); err != nil {
		t.Fatal(err)
	}
	return pilot.Options{Directory: dir, Scope: "home", Epoch: 7, Baseline: pool(2), Queue: 1, Timeout: 5 * time.Second}, p
}

func startPilot(t *testing.T, opts pilot.Options, e pilot.Executor) (*pilot.Owner, context.CancelFunc, <-chan error) {
	t.Helper()
	o, err := pilot.New(opts, e)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	select {
	case <-o.Ready():
	case err := <-done:
		t.Fatal(err)
	case <-time.After(15 * time.Second):
		t.Fatal("startup timeout")
	}
	return o, stop, done
}

func edit(t *testing.T, o *pilot.Owner) workflow.Command {
	t.Helper()
	req := config.Request{Reason: "limits", Settings: pool(4)}
	req.Settings.TimeoutMS = 90
	plan, err := o.Preview(req)
	if err != nil {
		t.Fatal(err)
	}
	return workflow.Command{Actor: "admin", Token: "one", Request: req, Digest: plan.Digest, Deadline: time.Now().Add(time.Minute)}
}

func submit(t *testing.T, o *pilot.Owner, cmd workflow.Command) <-chan pilot.Result {
	t.Helper()
	ch, err := o.Submit(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

type faults struct {
	simulator.Pool
	apply   func(context.Context, pilot.Change) error
	inspect func(context.Context, string) (pilot.Observation, error)
}

func (f faults) Apply(ctx context.Context, c pilot.Change) error {
	if f.apply != nil {
		return f.apply(ctx, c)
	}
	return f.Pool.Apply(ctx, c)
}
func (f faults) Inspect(ctx context.Context, s string) (pilot.Observation, error) {
	if f.inspect != nil {
		return f.inspect(ctx, s)
	}
	return f.Pool.Inspect(ctx, s)
}

func TestPilotQueueShutdown(t *testing.T) {
	opts, p := lab(t)
	entered := make(chan struct{})
	f := faults{Pool: p, apply: func(ctx context.Context, c pilot.Change) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}}
	o, stop, done := startPilot(t, opts, f)
	if _, ok := o.Status().Views.Get(state.Runtime); !ok {
		t.Fatal("no heartbeat")
	}
	other, err := pilot.New(opts, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.Submit(t.Context(), workflow.Command{}); !errors.Is(err, pilot.ErrNotReady) {
		t.Fatal(err)
	}
	if err = other.Run(t.Context()); !errors.Is(err, store.ErrBusy) {
		t.Fatal(err)
	}
	cmd := edit(t, o)
	first := submit(t, o, cmd)
	select {
	case <-entered:
	case r := <-first:
		t.Fatal(r)
	}
	if o.Status().Phase != op.Applying {
		t.Fatal(o.Status())
	}
	second := submit(t, o, cmd)
	if _, err = o.Submit(t.Context(), cmd); !errors.Is(err, pilot.ErrQueueFull) {
		t.Fatal(err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if o.Status().Ready || o.Status().Queued != 0 {
		t.Fatal(o.Status())
	}
	if r := <-first; !errors.Is(r.Err, context.Canceled) {
		t.Fatal(r)
	}
	if r := <-second; !errors.Is(r.Err, pilot.ErrNotReady) {
		t.Fatal(r)
	}
	// Boot fences the unexecuted grant before admitting replayed commands.
	o, stop, done = startPilot(t, opts, p)
	if r := <-submit(t, o, cmd); !r.Replay || r.Phase != op.Compensated {
		t.Fatal(r)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPilotOutcomes(t *testing.T) {
	for _, mode := range []string{"success", "partial", "reply-lost", "deadline", "transfer"} {
		t.Run(mode, func(t *testing.T) {
			opts, p := lab(t)
			var grant pilot.Change
			f := faults{Pool: p, apply: func(ctx context.Context, c pilot.Change) error {
				grant = c
				switch mode {
				case "partial":
					return p.ApplyPartial(ctx, c)
				case "reply-lost":
					if err := p.Apply(ctx, c); err != nil {
						return err
					}
					return errors.New("reply lost")
				case "deadline":
					c.Until = time.Now().Add(-time.Second)
				case "transfer":
					if err := p.Transfer(ctx, "other", 8); err != nil {
						return err
					}
				}
				return p.Apply(ctx, c)
			}}
			o, stop, done := startPilot(t, opts, f)
			cmd := edit(t, o)
			result := <-submit(t, o, cmd)
			if mode == "transfer" {
				if result.Phase != op.Recovery || !errors.Is(result.Err, op.ErrConflict) {
					t.Fatal(result)
				}
				if err := <-done; !errors.Is(err, state.ErrUnverified) {
					t.Fatal(err)
				}
				if _, ok := o.Status().Views.Get(state.Recovery); !ok || o.Status().Ready {
					t.Fatal(o.Status())
				}
				again, _ := pilot.New(opts, p)
				if err := again.Run(t.Context()); !errors.Is(err, recovery.ErrPending) {
					t.Fatal(err)
				}
				if _, ok := again.Status().Views.Get(state.Recovery); !ok || again.Status().ID != result.ID {
					t.Fatal("startup lost recovery state")
				}
			} else {
				want := op.Committed
				if mode == "partial" || mode == "deadline" {
					want = op.Compensated
				}
				if result.Phase != want || (result.Err == nil) != (want == op.Committed) {
					t.Fatal(result)
				}
				if replay := <-submit(t, o, cmd); !replay.Replay || replay.ID != result.ID || replay.Phase != want {
					t.Fatal(replay)
				}
				stop()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if err := p.Apply(t.Context(), grant); !errors.Is(err, op.ErrConflict) {
				t.Fatal("late write", err)
			}
			receipt, err := p.Receipt(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			writes, undos := uint64(1), uint64(0)
			if mode == "partial" {
				undos = 1
			}
			if mode == "transfer" || mode == "deadline" {
				writes = 0
			}
			actual := pool(2)
			if result.Phase == op.Committed {
				actual = cmd.Request.Settings
			}
			if receipt.Writes != writes || receipt.Undos != undos || receipt.Actual != actual {
				t.Fatal(receipt)
			}
		})
	}
}

func TestPilotStartupTimeout(t *testing.T) {
	opts, p := lab(t)
	opts.Timeout = 40 * time.Millisecond
	f := faults{Pool: p, inspect: func(ctx context.Context, _ string) (pilot.Observation, error) {
		<-ctx.Done()
		return pilot.Observation{}, ctx.Err()
	}}
	o, err := pilot.New(opts, f)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Run(t.Context()); !errors.Is(err, context.DeadlineExceeded) || o.Status().Ready {
		t.Fatal(err)
	}
	if err = store.WithActive(t.Context(), opts.Directory, func(*store.Store) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestPilotCrashAfterEffect(t *testing.T) {
	const name = "VPNGUARD_PILOT_CRASH"
	if dir := os.Getenv(name); dir != "" {
		p := simulator.Pool{Directory: os.Getenv("VPNGUARD_PILOT_POOL")}
		opts := pilot.Options{Directory: dir, Scope: "home", Baseline: pool(2), Epoch: 7, Queue: 1, Timeout: 10 * time.Second}
		f := faults{Pool: p, apply: func(ctx context.Context, c pilot.Change) error {
			if err := p.Apply(ctx, c); err != nil {
				return err
			}
			os.Exit(17)
			return nil
		}}
		o, _, _ := startPilot(t, opts, f)
		t.Fatal(<-submit(t, o, edit(t, o)))
	}
	opts, p := lab(t)
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPilotCrashAfterEffect$")
	child.Env = append(os.Environ(), name+"="+opts.Directory, "VPNGUARD_PILOT_POOL="+p.Directory)
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 17 {
		t.Fatalf("%v %s", err, out)
	}
	o, stop, done := startPilot(t, opts, p)
	cmd := workflow.Command{Actor: "admin", Token: "one", Request: config.Request{Settings: pool(4)}}
	cmd.Request.Settings.TimeoutMS = 90
	r := <-submit(t, o, cmd)
	if !r.Replay || r.Phase != op.Committed || r.Err != nil {
		t.Fatal(r)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	receipt, err := p.Receipt(t.Context())
	if err != nil || !receipt.Sealed || receipt.Writes != 1 || receipt.ID != r.ID {
		t.Fatal(receipt, err)
	}
	if err = store.WithActive(t.Context(), opts.Directory, func(s *store.Store) error {
		b, e := s.PolicyBatch(t.Context(), "home", 2)
		if e != nil || len(b.Events) != 1 || b.Events[0].ID != r.ID {
			t.Fatal(b, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPilotHeartbeatExpiresDuringBlockedRead(t *testing.T) {
	opts, p := lab(t)
	entered, release := make(chan struct{}), make(chan struct{})
	first := true
	f := faults{Pool: p, inspect: func(ctx context.Context, scope string) (pilot.Observation, error) {
		if first {
			first = false
			v, err := p.Inspect(ctx, scope)
			v.Expires = v.Recorded.Add(150 * time.Millisecond)
			return v, err
		}
		close(entered)
		select {
		case <-release:
			return pilot.Observation{}, state.ErrOwner
		case <-ctx.Done():
			return pilot.Observation{}, ctx.Err()
		}
	}}
	o, _, done := startPilot(t, opts, f)
	<-entered
	rec, _ := o.Status().Views.Get(state.Runtime)
	<-time.After(time.Until(rec.Expires) + time.Millisecond)
	if o.Status().Ready {
		t.Fatal("expired heartbeat")
	}
	if _, err := o.Submit(t.Context(), workflow.Command{}); !errors.Is(err, pilot.ErrNotReady) {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; !errors.Is(err, state.ErrOwner) {
		t.Fatal(err)
	}
}

func TestPilotConcurrentReplay(t *testing.T) {
	opts, p := lab(t)
	opts.Queue = 32
	o, stop, done := startPilot(t, opts, p)
	cmd := edit(t, o)
	const n = 24
	results := make(chan pilot.Result, n)
	for range n {
		go func() {
			ch, err := o.Submit(t.Context(), cmd)
			if err != nil {
				results <- pilot.Result{Err: err}
				return
			}
			results <- <-ch
		}()
	}
	var id string
	var first int
	for range n {
		r := <-results
		if r.Err != nil || r.Phase != op.Committed || id != "" && r.ID != id {
			t.Fatal(r)
		}
		id = r.ID
		if !r.Replay {
			first++
		}
	}
	if first != 1 {
		t.Fatal(first)
	}
	stale := cmd
	stale.Token = "different"
	if r := <-submit(t, o, stale); !errors.Is(r.Err, config.ErrConflict) {
		t.Fatal(r)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r, err := p.Receipt(t.Context())
	if err != nil || r.Writes != 1 {
		t.Fatal(r, err)
	}
}

func TestPilotDeadlineDuringRead(t *testing.T) {
	opts, p := lab(t)
	calls := 0
	f := faults{Pool: p, inspect: func(ctx context.Context, s string) (pilot.Observation, error) {
		calls++
		if calls == 2 {
			// Let the command deadline pass after the durable Claim.
			<-time.After(300 * time.Millisecond)
		}
		return p.Inspect(ctx, s)
	}}
	o, stop, done := startPilot(t, opts, f)
	cmd := edit(t, o)
	cmd.Deadline = time.Now().Add(200 * time.Millisecond)
	r := <-submit(t, o, cmd)
	if !errors.Is(r.Err, op.ErrExpired) || r.Phase != op.Compensated {
		t.Fatal(r)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	receipt, err := p.Receipt(t.Context())
	if err != nil || receipt.Writes != 0 || !receipt.Sealed {
		t.Fatal(receipt, err)
	}
}
