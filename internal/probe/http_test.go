package probe

import (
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
		var e Engine
		var count atomic.Int32
		release := make(chan struct{})
		run := func() HTTP { count.Add(1); <-release; return HTTP{Status: 204} }
		for _, id := range []string{"a", "a", "b"} {
			go e.Measure(Key{id, "example"}, run)
		}
		synctest.Wait()
		if count.Load() != 2 {
			t.Fatal(count.Load())
		}
		close(release)
		synctest.Wait()
		e.Measure(Key{"a", "example"}, run)
		if count.Load() != 3 {
			t.Fatal("stale result")
		}
	})
}
