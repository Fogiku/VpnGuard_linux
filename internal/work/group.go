// Package work owns the gateway's background jobs and coalesced requests.
package work

import (
	"context"
	"sync"
	"time"
)

// Group stops periodic work on cancellation. Call Wait after external
// producers (HTTP, listeners and pollers) have stopped admitting jobs.
type Group struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
	sealed bool
}

func New() *Group {
	ctx, cancel := context.WithCancel(context.Background())
	return &Group{ctx: ctx, cancel: cancel}
}
func (g *Group) Context() context.Context { return g.ctx }

// Enter tracks a caller-owned task, including hijacked HTTP connections.
// The returned release function must be called exactly once.
func (g *Group) Enter() (func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sealed || g.ctx.Err() != nil {
		return nil, false
	}
	g.wg.Add(1)
	return g.wg.Done, true
}

// Existing producers can still enqueue cleanup after Stop. Wait seals the
// group once producers have drained, eliminating the Add/Wait race at zero.
func (g *Group) Go(f func()) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sealed {
		return false
	}
	g.wg.Go(f)
	return true
}
func (g *Group) Stop() { g.cancel() }
func (g *Group) Wait() {
	g.mu.Lock()
	g.sealed = true
	g.mu.Unlock()
	g.wg.Wait()
}
func (g *Group) Every(delay, interval time.Duration, run func()) {
	g.Go(func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		for {
			select {
			case <-g.ctx.Done():
				return
			case <-timer.C:
			}
			if g.ctx.Err() != nil {
				return
			}
			run()
			timer.Reset(interval)
		}
	})
}

type call[T any] struct {
	done   chan struct{}
	result T
}

// KeyedFlight coalesces overlapping calls only. No result survives completion.
type KeyedFlight[K comparable, T any] struct {
	mu     sync.Mutex
	active map[K]*call[T]
}

func (f *KeyedFlight[K, T]) Do(key K, fn func() T) T {
	result, _ := f.DoContext(context.Background(), key, fn)
	return result
}

// DoContext lets a follower stop waiting without interrupting the leader.
// The leader owns the context and cancellation of fn.
func (f *KeyedFlight[K, T]) DoContext(ctx context.Context, key K, fn func() T) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	f.mu.Lock()
	if c := f.active[key]; c != nil {
		f.mu.Unlock()
		select {
		case <-c.done:
			return c.result, nil
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
	if f.active == nil {
		f.active = make(map[K]*call[T])
	}
	c := &call[T]{done: make(chan struct{})}
	f.active[key] = c
	f.mu.Unlock()
	defer func() { f.mu.Lock(); delete(f.active, key); close(c.done); f.mu.Unlock() }()
	c.result = fn()
	return c.result, nil
}

type Flight[T any] struct{ one KeyedFlight[struct{}, T] }

func (f *Flight[T]) Do(fn func() T) T { return f.one.Do(struct{}{}, fn) }
