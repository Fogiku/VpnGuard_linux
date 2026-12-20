package integration

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/store"
)

// Default to one burst for ordinary CI. To exercise sustained backpressure:
// VPNGUARD_FLEET_SOAK=3m go test -count=1 -timeout=5m -v ./internal/core/integration -run '^TestPilotFleetSoak$'
func TestPilotFleetSoak(t *testing.T) {
	var duration time.Duration
	if raw := os.Getenv("VPNGUARD_FLEET_SOAK"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 || d > time.Hour {
			t.Fatalf("invalid VPNGUARD_FLEET_SOAK %q (expected duration in (0,1h])", raw)
		}
		duration = d
	}
	a, first, b, second := twoPools(t)
	a.Queue, b.Queue = 4, 6
	// Model two different executor latencies. One edit per profile per burst
	// bounds actual writes even when callers repeatedly retry the same key.
	delayed := func(p simulator.Pool, latency time.Duration) faults {
		return faults{Pool: p, apply: func(ctx context.Context, c pilot.Change) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(latency):
				return p.Apply(ctx, c)
			}
		}}
	}
	x, y := member(t, a, delayed(first, 65*time.Millisecond)), member(t, b, delayed(second, 15*time.Millisecond))
	stop, done := startFleet(t, x, y)
	type profileLoad struct {
		opts                                      pilot.Options
		owner                                     *pilot.Owner
		pool                                      simulator.Pool
		burst, committed, replays, full, maxQueue int
		accepted                                  []<-chan pilot.Result
	}
	profiles := []*profileLoad{
		{opts: a, owner: x, pool: first, burst: 32},
		{opts: b, owner: y, pool: second, burst: 16},
	}
	ctx := t.Context()
	start := time.Now()
	nextReport := start.Add(30 * time.Second)
	var maxHeap uint64
	var maxFiles int64
	var maxWorkers int
	var maxLatency time.Duration
	report := func(rounds int) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		var total int64
		for _, dir := range []string{a.Directory, first.Directory, second.Directory} {
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				info, err := entry.Info()
				if err != nil {
					t.Fatal(err)
				}
				total += info.Size()
			}
		}
		maxFiles, maxWorkers, maxHeap = max(maxFiles, total), max(maxWorkers, runtime.NumGoroutine()), max(maxHeap, m.HeapAlloc)
		t.Logf("elapsed=%s rounds=%d maxBurstLatency=%s sampledMaxHeapBytes=%d sampledMaxFilesBytes=%d sampledMaxGoroutines=%d",
			time.Since(start).Round(time.Millisecond), rounds, maxLatency.Round(time.Millisecond), maxHeap, maxFiles, maxWorkers)
		for _, p := range profiles {
			t.Logf("scope=%s submitted=%d committed=%d replays=%d full=%d maxQueued=%d capacity=%d",
				p.opts.Scope, rounds*p.burst, p.committed, p.replays, p.full, p.maxQueue, p.opts.Queue)
		}
	}
	rounds := 0
	for {
		begin := time.Now()
		for _, p := range profiles {
			cmd := fleetEdit(t, p.owner, rounds)
			p.accepted = p.accepted[:0]
			for range p.burst {
				result, err := p.owner.Submit(ctx, cmd)
				switch {
				case errors.Is(err, pilot.ErrQueueFull):
					p.full++
				case err != nil:
					t.Fatal(p.opts.Scope, rounds, err)
				default:
					p.accepted = append(p.accepted, result)
				}
				p.maxQueue = max(p.maxQueue, p.owner.Status().Queued)
			}
		}
		for _, p := range profiles {
			var id string
			for _, reply := range p.accepted {
				r := <-reply
				if r.Err != nil || r.ID == "" || r.Phase != op.Committed || id != "" && r.ID != id {
					t.Fatal(p.opts.Scope, rounds, r)
				}
				id = r.ID
				if r.Replay {
					p.replays++
				} else {
					p.committed++
				}
			}
			s := p.owner.Status()
			if !s.Ready || s.Queued != 0 || p.committed != rounds+1 || p.maxQueue > p.opts.Queue {
				t.Fatal(p.opts.Scope, rounds, p.committed, p.maxQueue, s)
			}
		}
		maxLatency = max(maxLatency, time.Since(begin))
		rounds++
		if duration == 0 {
			break
		}
		// Cap the offer rate at two bursts per second. Never catch up
		// missed ticks by issuing unbounded writes to a slow filesystem.
		until := min(time.Until(begin.Add(500*time.Millisecond)), time.Until(start.Add(duration)))
		if until > 0 {
			select {
			case <-time.After(until):
			case err := <-done:
				t.Fatal("fleet stopped unexpectedly", err)
			}
		}
		if time.Since(start) >= duration {
			break
		}
		if time.Now().After(nextReport) {
			report(rounds)
			nextReport = time.Now().Add(30 * time.Second)
		}
	}
	report(rounds)
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		rec, err := p.pool.Receipt(ctx)
		if err != nil || rec.Writes != uint64(rounds) || !rec.Sealed || rec.Undos != 0 ||
			p.full == 0 || p.replays == 0 || p.committed+p.replays+p.full != rounds*p.burst {
			t.Fatal(p.opts.Scope, rounds, rec, err)
		}
	}
	if err := store.WithActive(ctx, a.Directory, func(db *store.Store) error {
		pending, err := db.Pending(ctx, "")
		if err != nil || len(pending) != 0 {
			t.Fatal(pending, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
