package pilot

import (
	"context"

	"vpnguard/contracts/events"
	"vpnguard/internal/core/store"
)

// WatchPolicy registers before the caller reads the journal. Notifications
// can coalesce. A receiver always resumes using the durable position.
func (o *Owner) WatchPolicy() (<-chan struct{}, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.statusLocked().Ready {
		return nil, ErrNotReady
	}
	if o.changed == nil {
		o.changed = make(chan struct{})
	}
	return o.changed, nil
}
func (o *Owner) notifyLocked() {
	if o.changed != nil {
		close(o.changed)
		o.changed = nil
	}
}

// DeliverNext borrows the active store without exposing it to a process.
// Only trusted host adapters may construct Subscription and receive callbacks.
// No journal transaction or owner lock spans delivery. Fleet shutdown cancels
// and joins active callbacks before releasing the directory.
func (o *Owner) DeliverNext(ctx context.Context, q store.Subscription, after events.Position, receive func(context.Context, store.Delivery) (events.Position, error)) (bool, error) {
	return o.withConsumer(ctx, q.Profile, q.Consumer, func(work context.Context, db *store.Store) (bool, error) {
		return db.DeliverNext(work, q, after, receive)
	})
}

// RetireModuleCursor is available only to the trusted host after removal
// of the installation. Share the delivery reservation and lifetime barrier.
func (o *Owner) RetireModuleCursor(ctx context.Context, scope, consumer string) error {
	_, err := o.withConsumer(ctx, scope, consumer, func(work context.Context, db *store.Store) (bool, error) {
		return false, db.RetireModuleCursor(work, scope, consumer)
	})
	return err
}

func (o *Owner) withConsumer(ctx context.Context, scope, consumer string, use func(context.Context, *store.Store) (bool, error)) (bool, error) {
	if scope != o.opts.Scope {
		return false, ErrDenied
	}
	o.mu.Lock()
	if !o.statusLocked().Ready || o.journal == nil {
		o.mu.Unlock()
		return false, ErrNotReady
	}
	if o.delivering[consumer] || len(o.delivering) >= store.MaxBatch {
		o.mu.Unlock()
		return false, ErrQueueFull
	}
	if o.delivering == nil {
		o.delivering = make(map[string]bool)
	}
	o.delivering[consumer] = true
	db, life := o.journal, o.life
	o.reads.Add(1)
	o.mu.Unlock()
	work, cancel := context.WithTimeout(ctx, o.opts.Timeout)
	detach := context.AfterFunc(life, cancel)
	defer func() {
		detach()
		cancel()
		o.mu.Lock()
		delete(o.delivering, consumer)
		o.mu.Unlock()
		o.reads.Done()
	}()
	return use(work, db)
}
