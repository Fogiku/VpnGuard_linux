package work

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestBoundedRouteDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		b := NewBatch(700*time.Millisecond, 3*time.Second)
		type result struct {
			reason string
			keep   bool
		}
		got := make(chan result, 5)
		go b.Run(ctx, func(reason string, keep bool) { got <- result{reason, keep} })
		b.Request("user", true, false)
		for range 5 {
			time.Sleep(500 * time.Millisecond)
			b.Request("metric", false, false)
		}
		synctest.Wait()
		if len(got) != 0 {
			t.Fatal("premature apply")
		}
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()
		if len(got) != 1 || !(<-got).keep {
			t.Fatal("starved user change")
		}
		b.Request("slow", false, false)
		b.Request("exit", true, true)
		synctest.Wait()
		if len(got) != 1 || (<-got).reason != "exit" {
			t.Fatal("urgent change did not win")
		}
		b.Request("cancelled", true, false)
		cancel()
		time.Sleep(5 * time.Second)
		if len(got) != 0 {
			t.Fatal("stale callback")
		}
	})
}
func TestGroupAndFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := New()
		var f Flight[int]
		var runs, calls atomic.Int32
		gate := make(chan struct{})
		for range 10 {
			g.Go(func() {
				if f.Do(func() int { runs.Add(1); <-gate; return 7 }) != 7 {
					t.Error("wrong shared result")
				}
				calls.Add(1)
			})
		}
		g.Every(time.Hour, time.Hour, func() { t.Error("tick after cancellation") })
		synctest.Wait()
		g.Stop()
		close(gate)
		g.Wait()
		if runs.Load() != 1 || calls.Load() != 10 {
			t.Fatal(runs.Load(), calls.Load())
		}
	})
}
