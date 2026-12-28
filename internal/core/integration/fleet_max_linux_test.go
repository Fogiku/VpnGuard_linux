package integration

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/store"
)

// VPNGUARD_FLEET_MAX=5m go test -count=1 -timeout=8m -v ./internal/core/integration -run '^TestPilotFleetMax$'
// Every profile gets a distinct executor and a worker against one real journal.
// Rotate the first sender and the retry-heavy profiles on every burst.
func TestPilotFleetMax(t *testing.T) {
	raw := os.Getenv("VPNGUARD_FLEET_MAX")
	if raw == "" {
		t.Skip("set VPNGUARD_FLEET_MAX to run the full fleet load test")
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration <= 0 || duration > time.Hour {
		t.Fatalf("invalid VPNGUARD_FLEET_MAX %q (expected duration in (0,1h])", raw)
	}
	interval := 5 * time.Second
	if value := os.Getenv("VPNGUARD_FLEET_INTERVAL"); value != "" {
		interval, err = time.ParseDuration(value)
		if err != nil || interval < time.Second || interval > 5*time.Second || duration/interval > 720 {
			t.Fatal("expected 1s–5s between bursts and at most 720 planned rounds")
		}
	}
	ctx := t.Context()
	type scopeLoad struct {
		opts    pilot.Options
		pool    simulator.Pool
		owner   *pilot.Owner
		replies []<-chan pilot.Result
		ids     []string
	}
	base, first := lab(t)
	base.Timeout = 20 * time.Second
	scopes := make([]scopeLoad, pilot.MaxProfiles)
	owners := make([]*pilot.Owner, len(scopes))
	if err := store.WithActive(ctx, base.Directory, func(db *store.Store) error {
		for i := range scopes {
			opts, p := base, first
			opts.Queue = 2 + i%4
			if i != 0 {
				opts.Scope = fmt.Sprintf("profile-%02d", i)
				opts.Epoch += int64(i)
				p = simulator.Pool{Directory: t.TempDir()}
				if err := os.Chmod(p.Directory, 0700); err != nil {
					return err
				}
				if err := p.Init(ctx, opts.Scope, opts.Epoch, opts.Baseline); err != nil {
					return err
				}
				if err := db.InitScope(ctx, opts.Scope, profile.Normalized(opts.Scope, opts.Baseline)); err != nil {
					return err
				}
			}
			owners[i] = member(t, opts, p)
			scopes[i] = scopeLoad{opts: opts, pool: p, owner: owners[i]}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	usage := func() (time.Duration, int64) {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
			t.Fatal(err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano()), int64(u.Maxrss)
	}
	stop, done := startFleet(t, owners...)
	initialCPU, _ := usage()
	start := time.Now()
	nextReport := start.Add(30 * time.Second)
	var rounds, submitted, committed, replays, refused, maxQueued int
	var slowest time.Duration
	// Report the duration of a complete 64-profile burst. A pending
	// observer is counted, unlike a timer around Submit alone.
	var bursts []time.Duration
	var peakWAL, peakDB int64
	report := func() {
		samples := slices.Clone(bursts)
		slices.Sort(samples)
		percentile := func(n int) time.Duration { return samples[(n*len(samples)+99)/100-1] }
		cpu, rss := usage()
		wall := time.Since(start)
		t.Logf("elapsed=%s profiles=%d rounds=%d submitted=%d committed=%d replays=%d full=%d maxQueued=%d p95Burst=%s p99Burst=%s slowestBurst=%s timeout=%s cpu=%s oneCorePct=%.1f maxRSSKiB=%d sampledMaxDBBytes=%d sampledMaxWALBytes=%d goroutines=%d",
			wall.Round(time.Millisecond), len(scopes), rounds, submitted, committed, replays, refused, maxQueued, percentile(95).Round(time.Millisecond), percentile(99).Round(time.Millisecond), slowest.Round(time.Millisecond), base.Timeout, (cpu - initialCPU).Round(time.Millisecond), 100*float64(cpu-initialCPU)/float64(wall), rss, peakDB, peakWAL, runtime.NumGoroutine())
	}
	for time.Since(start) < duration || rounds == 0 {
		begin := time.Now()
		for j := range scopes {
			i := (j + rounds) % len(scopes)
			s := &scopes[i]
			cmd := fleetEdit(t, s.owner, rounds)
			s.replies = s.replies[:0]
			attempts := 2
			if (i+rounds)%4 == 0 {
				attempts = 12
			}
			for range attempts {
				submitted++
				ch, err := s.owner.Submit(ctx, cmd)
				switch {
				case errors.Is(err, pilot.ErrQueueFull):
					refused++
				case err != nil:
					t.Fatal(s.opts.Scope, rounds, err)
				default:
					s.replies = append(s.replies, ch)
				}
				n := s.owner.Status().Queued
				if n > s.opts.Queue {
					t.Fatal("queue overflow", s.opts.Scope, n)
				}
				maxQueued = max(maxQueued, n)
			}
		}

		// All writes were offered before awaiting any reply. No fast
		// profile may hide a lost reply or starved peer in aggregate counts.
		deadline := time.NewTimer(time.Until(begin.Add(base.Timeout)))
		for i := range scopes {
			s := &scopes[i]
			var id string
			for _, ch := range s.replies {
				select {
				case <-deadline.C:
					t.Fatal("burst deadline", rounds, s.opts.Scope, s.owner.Status())
				case err := <-done:
					t.Fatal("unexpected shutdown", rounds, s.opts.Scope, err)
				case r := <-ch:
					if r.Err != nil || r.ID == "" || r.Phase != op.Committed || id != "" && r.ID != id {
						t.Fatal("invalid reply", s.opts.Scope, rounds, r)
					}
					id = r.ID
					if r.Replay {
						replays++
					} else {
						committed++
						s.ids = append(s.ids, id)
					}
				}
			}
			status := s.owner.Status()
			if len(s.ids) != rounds+1 || !status.Ready || status.Queued != 0 {
				t.Fatal("scope failed to advance exactly once", s.opts.Scope, rounds, status)
			}
		}
		deadline.Stop()
		rounds++
		bursts = append(bursts, time.Since(begin))
		slowest = max(slowest, bursts[len(bursts)-1])
		path := filepath.Join(base.Directory, string(store.Original))
		for name, peak := range map[string]*int64{path: &peakDB, path + "-wal": &peakWAL} {
			info, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			*peak = max(*peak, info.Size())
		}
		// Cap journal growth. Never issue catch-up bursts after a slow write.
		wait := min(time.Until(begin.Add(interval)), time.Until(start.Add(duration)))
		if wait > 0 {
			select {
			case <-time.After(wait):
			case err := <-done:
				t.Fatal("unexpected shutdown", err)
			}
		}
		if time.Now().After(nextReport) && time.Since(start) < duration {
			report()
			nextReport = time.Now().Add(30 * time.Second)
		}
	}
	report()
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if refused == 0 || replays == 0 || submitted != committed+replays+refused || committed != rounds*len(scopes) || slowest >= base.Timeout {
		t.Fatal("unexpected load counters or deadline")
	}

	// Reopen after shutdown, independently check the durable head, the
	// executor receipt and the ordered outbox against the returned IDs.
	snapshot := filepath.Join(t.TempDir(), "backup.db")
	var receipt store.Receipt
	if err := store.WithActive(ctx, base.Directory, func(db *store.Store) error {
		pending, err := db.Pending(ctx, "")
		if err != nil || len(pending) != 0 {
			t.Fatal(pending, err)
		}
		for _, s := range scopes {
			scope := s.opts.Scope
			r, err := s.pool.Receipt(ctx)
			if err != nil || !r.Sealed || r.Partial || r.Undos != 0 || r.Writes != uint64(rounds) || r.ID != s.ids[rounds-1] || r.Epoch != s.opts.Epoch {
				t.Fatal("receipt mismatch", scope, r, err)
			}
			h, err := db.LoadHead(ctx, scope, profile.Normalized(scope, s.opts.Baseline))
			if err != nil || h.Generation != r.Generation || h.Revision != int64(rounds) || !bytes.Equal(h.Target, profile.Normalized(scope, r.Actual)) {
				t.Fatal("head mismatch", scope, h, err)
			}
		}
		started := time.Now()
		receipt, err = db.Backup(ctx, snapshot)
		t.Logf("backup=%v bytes=%d", time.Since(started), receipt.Bytes)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Drain only the restored database. A single batch cannot prove that
	// events after revision 64 are ordered, intact or even present.
	restored := filepath.Join(t.TempDir(), "restored.db")
	started := time.Now()
	if err := store.RestoreCopy(ctx, snapshot, restored, receipt); err != nil {
		t.Fatal(err)
	}
	t.Logf("restore=%v", time.Since(started))
	db, err := store.Open(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	verified := 0
	for _, s := range scopes {
		scope := s.opts.Scope
		for cursor := 0; ; {
			b, err := db.PolicyBatch(ctx, scope, store.MaxBatch)
			if err != nil || b.Cursor != int64(cursor) || b.Watermark != int64(rounds) || len(b.Events) != min(rounds-cursor, store.MaxBatch) {
				t.Fatal("outbox mismatch", scope, cursor, b, err)
			}
			if cursor == rounds {
				break
			}
			for _, event := range b.Events {
				if event.Scope != scope || event.Revision != int64(cursor+1) || event.ID != s.ids[cursor] {
					t.Fatal("event mismatch", scope, cursor, event)
				}
				if err := db.Acknowledge(ctx, event); err != nil {
					t.Fatal(err)
				}
				cursor++
				verified++
			}
		}
	}
	if verified != committed {
		t.Fatal("verified events", verified, committed)
	}
	t.Logf("verified events on restored copy=%d", verified)
}
