package probe

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestHTTPOutcomes(t *testing.T) {
	for _, c := range []struct {
		out       string
		exit      int
		reach, ok bool
	}{
		{"200 0.1", 0, true, true}, {"302", 0, true, true}, {"403", 0, true, false}, {"451", 0, true, false}, {"503", 0, true, false}, {"200 0.1", 28, true, false}, {"abc", 0, false, false}, {"000", 7, false, false}, {"200 NaN", 0, false, false},
	} {
		h := Curl(c.out, c.exit)
		if h.Reachable() != c.reach || h.Available() != c.ok {
			t.Fatal(c, h)
		}
	}
}
func TestConcurrentMeasurement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := NewEngine()
		var count atomic.Int32
		release := make(chan struct{})
		run := func() HTTP { count.Add(1); <-release; return HTTP{Status: 204} }
		for _, id := range []string{"a", "a", "b"} {
			go e.Measure(t.Context(), Key{id, "example"}, run)
		}
		synctest.Wait()
		if count.Load() != 2 {
			t.Fatal(count.Load())
		}
		close(release)
		synctest.Wait()
		e.Measure(t.Context(), Key{"a", "example"}, run)
		if count.Load() != 3 {
			t.Fatal("stale result")
		}
	})
}

func TestDistinctTargetsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		e := NewEngine()
		var count atomic.Int32
		for i := range 40 {
			go e.Measure(ctx, Key{Target: strconv.Itoa(i)}, func() HTTP { count.Add(1); <-ctx.Done(); return HTTP{ExitCode: -1} })
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if count.Load() != MaxConcurrent {
			t.Fatal(count.Load())
		}
	})
}

func TestCancelledFollowerDoesNotCancelSharedProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var e Engine
		key := Key{Target: "shared"}
		release := make(chan struct{})
		defer close(release)
		go e.Measure(t.Context(), key, func() HTTP { <-release; return HTTP{Status: 204} })
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan HTTP, 1)
		go func() { done <- e.Measure(ctx, key, func() HTTP { return HTTP{Status: 500} }) }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case result := <-done:
			if result.ExitCode != -1 {
				t.Fatal(result)
			}
		default:
			t.Fatal("cancelled follower blocked on shared probe")
		}
	})
}
