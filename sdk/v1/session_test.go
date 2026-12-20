package v1

import (
	"context"
	"sync"
	"testing"

	"vpnguard/contracts/rpc"
)

func request() rpc.Request {
	return rpc.Request{APIVersion: 1, ModuleID: "probe", ProfileID: "local", OperationID: "op", CorrelationID: "check", Generation: 23}
}

func TestSession(t *testing.T) {
	ctx := t.Context()
	r := request()
	s := NewSession(r.ModuleID)
	if _, err := s.Health(ctx, r); err != rpc.Unavailable {
		t.Fatal(err)
	}
	for range 2 {
		if ready, err := s.Start(ctx, r); err != nil || ready.Generation != r.Generation {
			t.Fatal(ready, err)
		}
	}
	for _, tc := range []struct {
		change func(*rpc.Request)
		want   error
	}{
		{func(q *rpc.Request) { q.ModuleID = "other" }, rpc.Denied},
		{func(q *rpc.Request) { q.ProfileID = "other" }, rpc.Denied},
		{func(q *rpc.Request) { q.APIVersion++ }, rpc.Incompatible},
		{func(q *rpc.Request) { q.Generation++ }, rpc.Conflict},
		{func(q *rpc.Request) { q.OperationID = "" }, rpc.Validation},
	} {
		q := r
		tc.change(&q)
		if _, err := s.Start(ctx, q); err != tc.want {
			t.Fatal(q, err)
		}
		if _, err := s.Health(ctx, q); err != tc.want {
			t.Fatal(q, err)
		}
		if err := s.Stop(ctx, q); err != tc.want {
			t.Fatal(q, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Stop(canceled, r); err != context.Canceled {
		t.Fatal(err)
	}
	if ready, err := s.Health(ctx, r); err != nil || ready.Generation != r.Generation {
		t.Fatal(ready, err)
	}
	for range 2 {
		if err := s.Stop(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Start(canceled, r); err != context.Canceled {
		t.Fatal(err)
	}
	if _, err := s.Health(ctx, r); err != rpc.Unavailable {
		t.Fatal(err)
	}
}

func TestConcurrentProfiles(t *testing.T) {
	ctx := t.Context()
	s := NewSession("probe")
	var group sync.WaitGroup
	results := make(chan error, 2)
	for _, profile := range []string{"a", "b"} {
		group.Go(func() {
			r := request()
			r.ProfileID = profile
			_, err := s.Start(ctx, r)
			results <- err
		})
	}
	group.Wait()
	a, b := <-results, <-results
	if !(a == nil && b == rpc.Denied || b == nil && a == rpc.Denied) {
		t.Fatal(a, b)
	}
}
