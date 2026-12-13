package work

import (
	"context"
	"sync"
	"time"
)

// Batch has one timer owner, one pending change and a bounded quiet period.
// Calls arriving while apply runs belong to the next batch.
type Batch struct {
	mu           sync.Mutex
	wake         chan struct{}
	quiet, limit time.Duration
	first, due   time.Time
	reason       string
	keep, urgent bool
}

func NewBatch(quiet, limit time.Duration) *Batch {
	return &Batch{wake: make(chan struct{}, 1), quiet: quiet, limit: limit}
}
func (b *Batch) Request(reason string, keep, urgent bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.first.IsZero() {
		b.first = now
	}
	b.keep = b.keep || keep
	if !b.urgent {
		b.reason = reason
		b.due = now.Add(b.quiet)
		if latest := b.first.Add(b.limit); latest.Before(b.due) {
			b.due = latest
		}
		if urgent {
			b.urgent = true
			b.due = now
		}
	}
	select {
	case b.wake <- struct{}{}:
	default:
	}
}
func (b *Batch) Run(ctx context.Context, apply func(string, bool)) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-b.wake:
		case <-timer.C:
		}
		b.mu.Lock()
		if b.first.IsZero() {
			b.mu.Unlock()
			continue
		}
		if delay := time.Until(b.due); delay > 0 {
			timer.Reset(delay)
			b.mu.Unlock()
			continue
		}
		reason, keep := b.reason, b.keep
		b.first, b.keep, b.urgent = time.Time{}, false, false
		b.mu.Unlock()
		if ctx.Err() == nil {
			apply(reason, keep)
		}
	}
}
