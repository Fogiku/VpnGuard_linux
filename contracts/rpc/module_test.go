package rpc

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

type stub func(context.Context, Request) (Ready, error)

func (f stub) Start(ctx context.Context, r Request) (Ready, error)  { return f(ctx, r) }
func (f stub) Health(ctx context.Context, r Request) (Ready, error) { return f(ctx, r) }
func (f stub) Stop(ctx context.Context, r Request) error {
	_, err := f(ctx, r)
	return err
}

func request() Request {
	return Request{APIVersion: 1, ProfileID: "home", ModuleID: "probe", Generation: 7,
		OperationID: "op-2", CorrelationID: "session-3"}
}

func allow(Method, string, string) bool { return true }

func bind(t *testing.T, f stub, auth Authorize) *Client {
	t.Helper()
	c, err := NewClient("probe", "home", f, time.Second, auth)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBoundTargetAndPermissions(t *testing.T) {
	r := request()
	count := 0
	enabled := true
	c := bind(t, func(_ context.Context, got Request) (Ready, error) {
		count++
		if got != r {
			t.Errorf("changed request %+v", got)
		}
		return Ready{Generation: got.Generation}, nil
	}, func(m Method, profile, module string) bool {
		return enabled && m == Health && profile == "home" && module == "probe"
	})
	if _, err := c.Start(t.Context(), r); err != Denied {
		t.Fatal(err)
	}
	if err := c.Stop(t.Context(), r); err != Denied {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		edit func(*Request)
		want Code
	}{
		{func(q *Request) { q.APIVersion++ }, Incompatible},
		{func(q *Request) { q.Generation = 0 }, Validation},
		{func(q *Request) { q.Generation = 1 << 53 }, Validation},
		{func(q *Request) { q.OperationID = "" }, Validation},
		{func(q *Request) { q.CorrelationID = "bad\n" }, Validation},
		{func(q *Request) { q.ProfileID = "other" }, Denied},
		{func(q *Request) { q.ModuleID = "other" }, Denied},
	} {
		q := r
		tc.edit(&q)
		if _, err := c.Health(t.Context(), q); err != tc.want {
			t.Errorf("%+v: %v", q, err)
		}
	}
	if got, err := c.Health(t.Context(), r); err != nil || got.Generation != r.Generation {
		t.Fatal(got, err)
	}
	enabled = false
	if _, err := c.Health(t.Context(), r); err != Denied || count != 1 {
		t.Fatal(err, count)
	}
}

func TestTypedErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want Code
	}{
		{nil, Conflict}, // stale acknowledgement
		{fmt.Errorf("private: %w", Validation), Validation},
		{Incompatible, Incompatible}, {Denied, Denied},
		{context.Canceled, Canceled}, {context.DeadlineExceeded, Timeout},
		{errors.New("private"), Unavailable}, {Code("private"), Unavailable},
	} {
		c := bind(t, func(context.Context, Request) (Ready, error) {
			return Ready{Generation: 1}, tc.err
		}, allow)
		if got, err := c.Start(t.Context(), request()); err != tc.want || got != (Ready{}) {
			t.Errorf("got %+v %v, want %v", got, err, tc.want)
		}
	}
}

func TestDeadlineAndHungHook(t *testing.T) {
	for _, budget := range []time.Duration{time.Millisecond, time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			gate := make(chan struct{})
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			want := min(budget, time.Second)
			c := bind(t, func(ctx context.Context, r Request) (Ready, error) {
				if d, ok := ctx.Deadline(); !ok || (time.Now().Equal(start) && d.Sub(start) != want) {
					t.Errorf("deadline=%v", d)
				}
				<-gate
				return Ready{Generation: r.Generation}, nil
			}, allow)
			if _, err := c.Start(ctx, request()); err != Timeout || time.Since(start) != want {
				t.Fatal(err, time.Since(start))
			}
			for range 100 {
				if _, err := c.Health(t.Context(), request()); err != Conflict {
					t.Fatal(err)
				}
			}
			close(gate)
			synctest.Wait()
			if err := c.Stop(t.Context(), request()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	stopped := make(chan struct{})
	c := bind(t, func(ctx context.Context, r Request) (Ready, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return Ready{Generation: r.Generation}, nil
	}, allow)
	go func() { <-started; cancel() }()
	if _, err := c.Health(ctx, request()); err != Canceled {
		t.Fatal(err)
	}
	<-stopped
	if _, err := c.Start(ctx, request()); err != Canceled {
		t.Fatal(err)
	}
}
