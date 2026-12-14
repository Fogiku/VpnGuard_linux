package work

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestInvalidPlanNeverPartiallyStarts(t *testing.T) {
	var count int
	hook := func() { count++ }
	for _, bad := range []Service{{ID: "a", Start: hook}, {ID: "b", Requires: []string{"b"}, Start: hook}, {ID: "b", Requires: []string{"missing"}, Start: hook}, {ID: "b"}} {
		if err := Start([]Service{{ID: "a", Start: hook}, bad}); err == nil || count != 0 {
			t.Fatal("invalid plan started")
		}
	}
	if err := Start([]Service{{ID: "a", Start: hook}, {ID: "b", Requires: []string{"a"}, Start: hook}}); err != nil || count != 2 {
		t.Fatal(err)
	}
}
func TestDrainClosesAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := New()
		leave, ok := g.Enter()
		if !ok {
			t.Fatal("refused active session")
		}
		g.Stop()
		if _, ok := g.Enter(); ok {
			t.Fatal("accepted after stop")
		}
		done := make(chan struct{})
		go func() { g.Wait(); close(done) }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("session skipped")
		default:
		}
		leave()
		<-done
		if g.Go(func() {}) {
			t.Fatal("admitted after wait")
		}
	})
}
func TestForEachCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var started, finished atomic.Int32
		done := make(chan struct{})
		go func() {
			ForEach(ctx, 100, 3, func(i int) {
				started.Add(1)
				<-ctx.Done()
				finished.Add(1)
			})
			close(done)
		}()
		synctest.Wait()
		cancel()
		<-done
		if started.Load() != 3 || finished.Load() != 3 {
			t.Fatalf("started=%d finished=%d", started.Load(), finished.Load())
		}
	})
}
