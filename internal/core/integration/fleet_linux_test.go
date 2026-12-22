package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

func twoPools(t *testing.T) (pilot.Options, simulator.Pool, pilot.Options, simulator.Pool) {
	t.Helper()
	a, first := lab(t)
	b := a
	b.Scope, b.Epoch = "office", 13
	ctx := t.Context()
	if err := store.WithActive(ctx, a.Directory, func(db *store.Store) error {
		return db.InitScope(ctx, b.Scope, profile.Normalized(b.Scope, b.Baseline))
	}); err != nil {
		t.Fatal(err)
	}
	second := simulator.Pool{Directory: t.TempDir()}
	if err := os.Chmod(second.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := second.Init(ctx, b.Scope, b.Epoch, b.Baseline); err != nil {
		t.Fatal(err)
	}
	return a, first, b, second
}

func member(t *testing.T, opts pilot.Options, e pilot.Executor) *pilot.Owner {
	t.Helper()
	o, err := pilot.New(opts, e)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func startFleet(t *testing.T, owners ...*pilot.Owner) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	done := make(chan error, 1)
	go func() { done <- pilot.RunFleet(ctx, owners...) }()
	for _, o := range owners {
		select {
		case <-o.Ready():
		case err := <-done:
			t.Fatal("startup", err)
		case <-time.After(10 * time.Second):
			t.Fatal("fleet startup timeout")
		}
	}
	return stop, done
}

func fleetEdit(t *testing.T, o *pilot.Owner, rev int) workflow.Command {
	t.Helper()
	req := config.Request{Reason: "limits", ExpectedRevision: uint64(rev), Settings: pool(uint16(3 + rev%2))}
	plan, err := o.Preview(req)
	if err != nil {
		t.Fatal(err)
	}
	return workflow.Command{Actor: "admin", Token: fmt.Sprint(rev), Request: req, Digest: plan.Digest, Deadline: time.Now().Add(time.Minute)}
}

func TestPilotFleetOverload(t *testing.T) {
	a, first, b, second := twoPools(t)
	blocked, release := make(chan struct{}), make(chan struct{})
	slow := faults{Pool: first, apply: func(ctx context.Context, change pilot.Change) error {
		select {
		case blocked <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-release:
			return first.Apply(ctx, change)
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	a.Queue = 4
	x, y := member(t, a, slow), member(t, b, second)
	stop, done := startFleet(t, y, x)
	ctx := t.Context()
	if err := x.Run(ctx); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	if err := member(t, a, first).Run(ctx); !errors.Is(err, store.ErrBusy) {
		t.Fatal(err)
	}
	const rounds = 24
	for i := range rounds {
		cmd := fleetEdit(t, x, i)
		running := submit(t, x, cmd)
		select {
		case <-blocked:
		case r := <-running:
			t.Fatal(r)
		}
		var queue []<-chan pilot.Result
		for range a.Queue {
			queue = append(queue, submit(t, x, cmd))
		}
		for range 512 {
			if _, err := x.Submit(ctx, cmd); !errors.Is(err, pilot.ErrQueueFull) {
				t.Fatal(i, err)
			}
		}
		// The two scopes share the same actor and token, but not a queue.
		r := <-submit(t, y, fleetEdit(t, y, i))
		if r.Err != nil || r.Replay || r.Phase != op.Committed || x.Status().Queued != a.Queue {
			t.Fatal(i, r, x.Status())
		}
		release <- struct{}{}
		result := <-running
		if result.Err != nil || result.Phase != op.Committed || result.ID == r.ID {
			t.Fatal(i, result)
		}
		for _, ch := range queue {
			if replay := <-ch; replay.Err != nil || replay.ID != result.ID || !replay.Replay {
				t.Fatal(i, replay)
			}
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, p := range []simulator.Pool{first, second} {
		if r, err := p.Receipt(ctx); err != nil || r.Writes != rounds || !r.Sealed {
			t.Fatal(r, err)
		}
	}
}

func TestPilotFleetStopAndRecover(t *testing.T) {
	a, first, b, second := twoPools(t)
	started := make(chan struct{}, 2)
	hold := func(p simulator.Pool, write bool) faults {
		return faults{Pool: p, apply: func(ctx context.Context, change pilot.Change) error {
			if write {
				if err := p.Apply(ctx, change); err != nil {
					return err
				}
			}
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}}
	}
	x, y := member(t, a, hold(first, true)), member(t, b, hold(second, false))
	stop, done := startFleet(t, x, y)
	one, two := edit(t, x), edit(t, y)
	running := []<-chan pilot.Result{submit(t, x, one), submit(t, y, two)}
	for range running {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("workers did not make independent progress")
		}
	}
	queued := []<-chan pilot.Result{submit(t, x, one), submit(t, y, two)}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i, o := range []*pilot.Owner{x, y} {
		if r := <-running[i]; !errors.Is(r.Err, context.Canceled) {
			t.Fatal(i, r)
		}
		if r := <-queued[i]; !errors.Is(r.Err, pilot.ErrNotReady) || o.Status().Ready || o.Status().Queued != 0 {
			t.Fatal(i, r, o.Status())
		}
		if _, ok := o.Status().Views.Get(state.Recovery); !ok {
			t.Fatal("missing shutdown checkpoint", i, o.Status())
		}
	}
	ctx := t.Context()
	if err := pilot.Handover(ctx, a, a.Epoch+1, first); !errors.Is(err, store.ErrUnresolved) {
		t.Fatal(err)
	}
	// Neither a missing profile nor a mismatched epoch may authorize a read-back.
	wrong := a
	wrong.Epoch++
	stale := member(t, wrong, first)
	if err := stale.Run(ctx); !errors.Is(err, recovery.ErrPending) {
		t.Fatal(err)
	}
	if _, ok := stale.Status().Views.Get(state.Recovery); !ok || stale.Status().Ready {
		t.Fatal(stale.Status())
	}
	for _, p := range []simulator.Pool{first, second} {
		if r, err := p.Receipt(ctx); err != nil || r.Sealed {
			t.Fatal(r, err)
		}
	}
	x, y = member(t, a, first), member(t, b, second)
	stop, done = startFleet(t, x, y)
	if r := <-submit(t, x, one); r.Err != nil || !r.Replay || r.Phase != op.Committed {
		t.Fatal(r)
	}
	if r := <-submit(t, y, two); r.Err != nil || !r.Replay || r.Phase != op.Compensated {
		t.Fatal(r)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := pilot.Handover(ctx, b, b.Epoch+1, second); err != nil {
		t.Fatal(err)
	}
}

func TestPilotFleetValidationAndFailure(t *testing.T) {
	a, first, b, second := twoPools(t)
	x := member(t, a, first)
	ctx := t.Context()
	for _, group := range [][]*pilot.Owner{nil, {x, nil}, make([]*pilot.Owner, pilot.MaxProfiles+1)} {
		if err := pilot.RunFleet(ctx, group...); !errors.Is(err, op.ErrInvalid) {
			t.Fatal(err)
		}
	}
	if err := pilot.RunFleet(ctx, x, member(t, a, first)); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	wrong := b
	wrong.Directory = t.TempDir()
	if err := pilot.RunFleet(ctx, x, member(t, wrong, second)); !errors.Is(err, op.ErrInvalid) {
		t.Fatal(err)
	}
	wrong = b
	wrong.Epoch++
	y := member(t, wrong, second)
	if err := pilot.RunFleet(ctx, x, y); !errors.Is(err, state.ErrUnverified) {
		t.Fatal(err)
	}
	for _, o := range []*pilot.Owner{x, y} {
		select {
		case <-o.Ready():
			t.Fatal("partial startup")
		default:
		}
		if _, ok := o.Status().Views.Get(state.Runtime); ok {
			t.Fatal("heartbeat after failed startup")
		}
	}
	// A loss of the executor after Ready must also stop the other worker.
	x, y = member(t, a, first), member(t, b, second)
	_, done := startFleet(t, x, y)
	if err := second.Transfer(ctx, "foreign", b.Epoch+1); err != nil {
		t.Fatal(err)
	}
	if r := <-submit(t, y, edit(t, y)); r.Err == nil {
		t.Fatal(r)
	}
	if err := <-done; !errors.Is(err, state.ErrUnverified) || x.Status().Ready || y.Status().Ready {
		t.Fatal(err, x.Status(), y.Status())
	}
}

func TestPilotFleetStartupExpiresBeforeLastRead(t *testing.T) {
	a, first, b, second := twoPools(t)
	var expiry time.Time
	x := member(t, a, faults{Pool: first, inspect: func(ctx context.Context, scope string) (pilot.Observation, error) {
		v, err := first.Inspect(ctx, scope)
		expiry = v.Recorded.Add(100 * time.Millisecond)
		v.Expires = expiry
		return v, err
	}})
	y := member(t, b, faults{Pool: second, inspect: func(ctx context.Context, scope string) (pilot.Observation, error) {
		select {
		case <-ctx.Done():
			return pilot.Observation{}, ctx.Err()
		case <-time.After(time.Until(expiry) + time.Millisecond):
			return second.Inspect(ctx, scope)
		}
	}})
	if err := pilot.RunFleet(t.Context(), x, y); !errors.Is(err, state.ErrStale) {
		t.Fatal(err)
	}
	for _, o := range []*pilot.Owner{x, y} {
		select {
		case <-o.Ready():
			t.Fatal("first observation expired before group readiness")
		default:
		}
	}
}
