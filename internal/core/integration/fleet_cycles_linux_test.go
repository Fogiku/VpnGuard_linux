package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/events"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

type fleetResources struct {
	goroutines, descriptors int
}

// This test runs serially. Wait for short-lived database/sql and cancellation
// goroutines to retire. Never force GC to close forgotten files. Also check
// the private paths directly so an unrelated file closing cannot mask a leak.
func settledFleet(t *testing.T, baseline fleetResources, dirs ...string) fleetResources {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var previous fleetResources
	stable := 0
	for {
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		var owned []string
		var now fleetResources
		for _, fd := range fds {
			name, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
			if errors.Is(err, os.ErrNotExist) {
				continue // ReadDir's own descriptor has already been closed.
			}
			if err != nil {
				t.Fatal(err)
			}
			now.descriptors++
			for _, dir := range dirs {
				if name == dir || strings.HasPrefix(name, dir+"/") {
					owned = append(owned, name)
				}
			}
		}
		now.goroutines = runtime.NumGoroutine()
		if now != previous {
			stable = 0
		}
		if len(owned) == 0 && (baseline.goroutines == 0 ||
			now.goroutines <= baseline.goroutines && now.descriptors <= baseline.descriptors) {
			stable++
			if stable == 3 {
				return now
			}
		} else {
			stable = 0
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 64<<10)
			n := runtime.Stack(buf, true)
			t.Fatalf("fleet failed to settle: baseline=%+v now=%+v owned=%v\n%s", baseline, now, owned, buf[:n])
		}
		previous = now
		time.Sleep(5 * time.Millisecond)
	}
}

// VPNGUARD_FLEET_CYCLES=64 go test -count=1 -race -v -timeout=5m ./internal/core/integration -run '^TestPilotFleetCycles$'
// Each run owns the same directory with fresh, single-use workers. Alternate
// graceful queue processing and shutdown with saturated queues. Each profile
// must advance exactly once on both paths, even with an outstanding reader.
func TestPilotFleetCycles(t *testing.T) {
	cycles := 4
	if raw := os.Getenv("VPNGUARD_FLEET_CYCLES"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 2 || n > 256 {
			t.Fatalf("invalid VPNGUARD_FLEET_CYCLES %q (expected 2..256)", raw)
		}
		cycles = n
	}
	a, first, b, second := twoPools(t)
	a.Queue, b.Queue = 3, 5
	dirs := []string{a.Directory, first.Directory, second.Directory}
	baseline := settledFleet(t, fleetResources{}, dirs...)
	var peak fleetResources
	start := time.Now()
	var overflow, committed, replays, drained int
	for round := range cycles {
		runFleetCycle(t, round, a, b, first, second)
		committed += 2
		overflow += 2
		if round%2 == 0 {
			replays += a.Queue + b.Queue
		} else {
			drained += a.Queue + b.Queue
		}
		idle := settledFleet(t, baseline, dirs...)
		peak.goroutines = max(peak.goroutines, idle.goroutines)
		peak.descriptors = max(peak.descriptors, idle.descriptors)
		if (round+1)%16 == 0 || round == cycles-1 {
			t.Logf("cycles=%d profiles=2 elapsed=%s committed=%d replay=%d full=%d drained=%d baseline=%+v idle=%+v maxIdle=%+v",
				round+1, time.Since(start).Round(time.Millisecond), committed, replays, overflow, drained, baseline, idle, peak)
		}
	}
}

func runFleetCycle(t *testing.T, round int, a, b pilot.Options, first, second simulator.Pool) {
	t.Helper()
	ctx := t.Context()
	type scope struct {
		opts    pilot.Options
		pool    simulator.Pool
		owner   *pilot.Owner
		paused  chan struct{}
		watch   <-chan struct{}
		cmd     workflow.Command
		applied <-chan pilot.Result
		queued  []<-chan pilot.Result
		id      string
	}
	group := []scope{{opts: a, pool: first}, {opts: b, pool: second}}
	release := make(chan struct{})
	for i := range group {
		s := &group[i]
		s.paused = make(chan struct{})
		// Stop the worker in its first heartbeat after a confirmed edit,
		// outside the store lock. This makes overload deterministic.
		previous, err := s.pool.Receipt(ctx)
		if err != nil {
			t.Fatal(round, err)
		}
		paused := false
		s.owner = member(t, s.opts, faults{Pool: s.pool, inspect: func(ctx context.Context, key string) (pilot.Observation, error) {
			v, err := s.pool.Inspect(ctx, key)
			if err == nil && !paused && v.Receipt.Sealed && v.Receipt.ID != previous.ID {
				paused = true
				close(s.paused)
				select {
				case <-release:
				case <-ctx.Done():
					return pilot.Observation{}, ctx.Err()
				}
			}
			return v, err
		}})
	}
	stop, done := startFleet(t, group[0].owner, group[1].owner)
	defer stop()
	deadline := time.NewTimer(a.Timeout)
	defer deadline.Stop()
	assertOwned := func() {
		t.Helper()
		if err := store.WithActive(ctx, a.Directory, func(*store.Store) error { return nil }); !errors.Is(err, store.ErrBusy) {
			t.Fatal(round, "lost exclusive lock", err)
		}
	}
	assertOwned()
	for i := range group {
		s := &group[i]
		s.cmd = fleetEdit(t, s.owner, round)
		s.applied = submit(t, s.owner, s.cmd)
	}
	for i := range group {
		s := &group[i]
		select {
		case r := <-s.applied:
			if r.Err != nil || r.ID == "" || r.Replay || r.Phase != op.Committed {
				t.Fatal(round, r)
			}
			s.id = r.ID
		case <-deadline.C:
			t.Fatal(round, "commit timed out")
		}
		select {
		case <-s.paused:
		case <-deadline.C:
			t.Fatal(round, "heartbeat timed out")
		}
		var err error
		s.watch, err = s.owner.WatchPolicy()
		if err != nil {
			t.Fatal(round, err)
		}
	}
	// Simulate a slow consumer on alternating profiles. Shutdown must
	// cancel the callback and wait for it before closing the journal.
	reader := &group[round%len(group)]
	entered, finished := make(chan struct{}), make(chan error, 1)
	cancelled, leave := make(chan struct{}), make(chan struct{})
	q := store.Subscription{Consumer: "slow", Profile: reader.opts.Scope,
		Limits:  store.ReplayLimits{MaxEvents: 1, MaxBytes: 4096, MaxAge: time.Minute},
		Allowed: func(context.Context, string, string, bool) bool { return true },
	}
	go func() {
		_, err := reader.owner.DeliverNext(ctx, q, events.Position{ProfileID: q.Profile}, func(work context.Context, d store.Delivery) (events.Position, error) {
			close(entered)
			<-work.Done()
			close(cancelled)
			select {
			case <-leave:
			case <-ctx.Done():
			}
			return events.Position{}, work.Err()
		})
		finished <- err
	}()
	select {
	case <-entered:
	case err := <-finished:
		t.Fatal(round, "reader stopped", err)
	case <-deadline.C:
		t.Fatal(round, "reader did not start")
	}
	for i := range group {
		s := &group[i]
		for range s.opts.Queue {
			s.queued = append(s.queued, submit(t, s.owner, s.cmd))
		}
		if _, err := s.owner.Submit(ctx, s.cmd); !errors.Is(err, pilot.ErrQueueFull) {
			t.Fatal(round, "queue not full", err)
		}
	}
	graceful := round%2 == 0
	if graceful {
		close(release)
	} else {
		stop()
	}
	for _, s := range group {
		for _, reply := range s.queued {
			select {
			case r := <-reply:
				if graceful {
					if r.ID != s.id || !r.Replay || r.Phase != op.Committed || r.Err != nil {
						t.Fatal(round, r)
					}
				} else if r.ID != "" || !errors.Is(r.Err, pilot.ErrNotReady) {
					t.Fatal(round, r)
				}
			case <-deadline.C:
				t.Fatal(round, "missing queued reply")
			}
		}
	}
	stop()
	select {
	case <-cancelled:
		assertOwned()
		close(leave)
	case err := <-done:
		t.Fatal(round, "fleet exited while subscriber held a borrowed journal", err)
	case <-deadline.C:
		t.Fatal(round, "subscriber did not receive shutdown")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(round, err)
		}
	case <-deadline.C:
		t.Fatal(round, "shutdown timed out")
	}
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(round, "reader", err)
		}
	case <-deadline.C:
		t.Fatal(round, "reader still running")
	}
	for _, s := range group {
		select {
		case <-s.watch:
		default:
			t.Fatal(round, "stale notification channel")
		}
		if st := s.owner.Status(); st.Ready || st.Queued != 0 {
			t.Fatal(round, st)
		}
		if _, err := s.owner.Submit(ctx, s.cmd); !errors.Is(err, pilot.ErrNotReady) {
			t.Fatal(round, "retired owner accepted work", err)
		}
		r, err := s.pool.Receipt(ctx)
		if err != nil || r.ID != s.id || !r.Sealed || r.Writes != uint64(round+1) || r.Actual != s.cmd.Request.Settings {
			t.Fatal(round, r, err)
		}
	}
	// Reacquire from scratch after each run, including the final one.
	if err := store.WithActive(ctx, a.Directory, func(db *store.Store) error {
		if ids, err := db.Pending(ctx, ""); err != nil || len(ids) != 0 {
			t.Fatal(round, ids, err)
		}
		for _, s := range group {
			head, err := db.LoadHead(ctx, s.opts.Scope, nil)
			if err != nil || head.Revision != int64(round+1) {
				t.Fatal(round, s.opts.Scope, head, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(round, "cannot reopen after shutdown", err)
	}
}
