package pilot

import (
	"context"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/workflow"
)

// Reserve a single history reader per profile. Drain closes admission before
// waiting for outstanding readers. Never hold the owner lock over SQLite I/O.
func (o *Owner) beginRead(parent context.Context) (context.Context, func(), error) {
	if err := parent.Err(); err != nil {
		return nil, nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.statusLocked().Ready {
		return nil, nil, ErrNotReady
	}
	if o.reading {
		return nil, nil, ErrQueueFull
	}
	o.reading = true
	o.reads.Add(1)
	ctx, cancel := context.WithTimeout(parent, o.opts.Timeout)
	detach := context.AfterFunc(o.life, cancel)
	return ctx, func() {
		detach()
		cancel()
		o.mu.Lock()
		o.reading = false
		o.mu.Unlock()
		o.reads.Done()
	}, nil
}

// History is for an authorized reader of this specific profile. It shares
// the active journal with the worker without exposing the database handle.
func (o *Owner) History(parent context.Context, after uint64, limit int) (workflow.HistoryPage, error) {
	ctx, done, err := o.beginRead(parent)
	if err != nil {
		return workflow.HistoryPage{}, err
	}
	defer done()
	return o.c.History(ctx, after, limit)
}

// PreviewRestore prepares an ordinary change. A separate Submit with the
// reviewed digest, current revision and a fresh command key is required.
func (o *Owner) PreviewRestore(parent context.Context, source, expected uint64, reason string) (config.Request, config.Plan, error) {
	ctx, done, err := o.beginRead(parent)
	if err != nil {
		return config.Request{}, config.Plan{}, err
	}
	defer done()
	return o.c.PreviewRestore(ctx, source, expected, reason)
}
