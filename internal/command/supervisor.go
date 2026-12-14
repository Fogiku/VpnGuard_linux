package command

import (
	"context"
	"sync"
)

// Supervisor owns local helper lifetimes. Ordinary worker cancellation
// leaves rollback commands available. Close is the final shutdown barrier.
type Supervisor struct {
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	active  int
	drained chan struct{}
}

func NewSupervisor() *Supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	return &Supervisor{ctx: ctx, cancel: cancel, drained: make(chan struct{})}
}

// Bind combines a request's cancellation with the final process deadline.
// Release after Run or Wait, including on failure to start.
func (s *Supervisor) Bind(parent context.Context) (context.Context, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return s.ctx, func() {}
	}
	s.active++
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(s.ctx, cancel)
	return ctx, sync.OnceFunc(func() {
		stop()
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.active--
		if s.active == 0 && s.ctx.Err() != nil {
			close(s.drained)
		}
	})
}

func (s *Supervisor) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.ctx.Err() == nil {
		s.cancel()
		if s.active == 0 {
			close(s.drained)
		}
	}
	s.mu.Unlock()
	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
