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
}

func New() *Group {
	ctx, cancel := context.WithCancel(context.Background())
	return &Group{ctx: ctx, cancel: cancel}
}
func (g *Group) Context() context.Context { return g.ctx }
func (g *Group) Go(f func())              { g.wg.Go(f) }
func (g *Group) Stop()                    { g.cancel() }
func (g *Group) Wait()                    { g.wg.Wait() }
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
	f.mu.Lock()
	if c := f.active[key]; c != nil {
		f.mu.Unlock()
		<-c.done
		return c.result
	}
	if f.active == nil {
		f.active = make(map[K]*call[T])
	}
	c := &call[T]{done: make(chan struct{})}
	f.active[key] = c
	f.mu.Unlock()
	defer func() { f.mu.Lock(); delete(f.active, key); close(c.done); f.mu.Unlock() }()
	c.result = fn()
	return c.result
}

type Flight[T any] struct{ one KeyedFlight[struct{}, T] }

func (f *Flight[T]) Do(fn func() T) T { return f.one.Do(struct{}{}, fn) }
