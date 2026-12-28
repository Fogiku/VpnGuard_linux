package routing

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"time"
)

// Sample is supplied by one trusted tracker. Serial is a monotonically
// allocated connection instance number, independent of source port, protocol
// and address. The observation lease also bounds the classification evidence.
type Sample struct {
	Serial      uint64
	Observation ConnectionObservation
}

// Frame is a complete snapshot of one profile. The producer transfers
// ownership of Up and Samples to the receiver when sending the frame.
type Frame struct {
	Sequence uint64
	Policies Profiles
	Active   ActivePolicy
	Samples  []Sample
}

// ReviewBatch replaces the consumer's previous set. Only Keep is eligible
// for forwarding, and only before Next. A Reset invalidates the entire set.
// The consumer must enforce expiry independently even if the watch stalls.
type ReviewBatch struct {
	Digest   [32]byte // immutable policy, absent on reset
	Fence    Fence
	Sequence uint64
	Changes  []Transition
	Next     int64
	Reset    bool
}

type watched struct {
	sample Sample
	pin    Pin
}

type monitor struct {
	fence             Fence
	policies          Profiles
	up                map[string]bool
	live              map[string]watched
	last, next        int64
	sequence, highest uint64
}

func (m *monitor) accept(f Frame, now int64) (ReviewBatch, error) {
	a := f.Active
	p := f.Policies.plans[a.Fence.Scope]
	if len(f.Samples) > 4096 || len(a.Up) > 2*(maxRules+1) || f.Sequence == 0 {
		return ReviewBatch{}, ErrInvalid
	}
	if f.Sequence <= m.sequence || now < m.last || a.From <= 0 || a.From > now || now >= a.Until || a.Until > maxCounter ||
		p == nil || p.Preconditions() != a.Fence || a.Fence.Scope != m.fence.Scope || a.Fence.Epoch != m.fence.Epoch ||
		a.Fence.Generation < m.fence.Generation || a.Fence.Base < m.fence.Base {
		return ReviewBatch{}, ErrStale
	}
	if m.sequence != 0 && a.Fence.Generation == m.fence.Generation && p.Digest() != m.policies.plans[m.fence.Scope].Digest() {
		return ReviewBatch{}, ErrStale
	}
	ids := make(map[string]bool, len(f.Samples))
	serials := make(map[uint64]bool, len(f.Samples))
	highest := m.highest
	for _, v := range f.Samples {
		key := v.Observation.Connection.ID
		if !id(key) || v.Serial == 0 {
			return ReviewBatch{}, ErrInvalid
		}
		if ids[key] || serials[v.Serial] {
			return ReviewBatch{}, ErrConflict
		}
		ids[key], serials[v.Serial] = true, true
		highest = max(highest, v.Serial)
	}
	// Any rejected or missing instance stays retired. A replay in a later
	// full snapshot cannot undo a prior reconnect or expiry.
	next := make(map[string]watched, len(f.Samples))
	changes := make([]Transition, 0, len(f.Samples))
	for _, v := range f.Samples {
		o := v.Observation
		c := o.Connection
		old, found := m.live[c.ID]
		t := Transition{ID: c.ID, Change: Stop, Target: Decision{Action: Block}}
		switch {
		case o.Seen <= 0 || o.Seen > now || o.Until <= now || o.Until > maxCounter:
			t.Cause = ErrStale
		case found:
			prior := old.sample.Observation
			switch {
			case v.Serial != old.sample.Serial || o.Actual != prior.Actual || o.Exit != prior.Exit:
				t.Cause = ErrConflict
			case o.Seen < prior.Seen || now >= prior.Until || o.Seen == prior.Seen && o.Until > prior.Until:
				t.Cause = ErrStale
			default:
				t.Change, t.Target, t.Next, t.Cause = f.Policies.Review(old.pin, a.Fence, c, a.Up, now)
				if t.Change == Keep {
					t.Next.expires = min(t.Next.expires, a.Until)
				}
			}
		case v.Serial <= m.highest:
			t.Cause = ErrStale
		default:
			t.Next, t.Cause = f.Policies.Track(a.Fence, c, o.Actual, o.Exit, a.Up, now, a.Until)
			if t.Cause == nil {
				t.Change, t.Target = Keep, t.Next.decision
			} else if t.Cause == ErrConflict {
				// Preserve a rule's diagnosis on the first observation. A
				// different observed exit needs a fresh connection, never a
				// permit to leave the existing connection on the wrong path.
				if d, err := f.Policies.PreviewAt(a.Fence, c.Flow, a.Up, now); err == nil {
					if d.Action == Block {
						t.Target = d
					} else if (Target{Action: o.Actual, Exit: o.Exit}).ValidObservation() {
						t.Target = d
						if o.Actual != Block {
							t.Change = Reconnect
						}
					}
				}
			}
		}
		if t.Change == Keep {
			next[c.ID] = watched{v, t.Next}
		}
		changes = append(changes, t)
	}
	for key := range m.live {
		if !ids[key] {
			changes = append(changes, Transition{ID: key, Change: Stop, Target: Decision{Action: Block}, Cause: ErrStale})
		}
	}
	m.fence, m.sequence, m.highest = a.Fence, f.Sequence, highest
	m.policies, m.up, m.live = f.Policies, maps.Clone(a.Up), next
	return m.batch(now, changes), nil
}

func (m *monitor) batch(now int64, changes []Transition) ReviewBatch {
	m.last, m.next = now, 0
	if len(m.live) > 0 {
		m.next = m.policies.plans[m.fence.Scope].NextDNSChange(now)
		for _, w := range m.live {
			boundary := min(w.pin.expires, w.sample.Observation.Until)
			if m.next == 0 || boundary < m.next {
				m.next = boundary
			}
		}
	}
	slices.SortFunc(changes, func(a, b Transition) int { return cmp.Compare(a.ID, b.ID) })
	return ReviewBatch{Digest: m.policies.plans[m.fence.Scope].Digest(), Fence: m.fence, Sequence: m.sequence, Changes: changes, Next: m.next}
}

// Re-evaluate the *same* observations at a DNS transition or expiry. Do
// not claim a new observation, renew a lease or grant an unseen exit.
func (m *monitor) tick(now int64) ReviewBatch {
	changes := make([]Transition, 0, len(m.live))
	for key, w := range m.live {
		o := w.sample.Observation
		t := Transition{ID: key, Change: Stop, Target: Decision{Action: Block}, Cause: ErrStale}
		if now < o.Until {
			t.Change, t.Target, t.Next, t.Cause = m.policies.Review(w.pin, m.fence, o.Connection, m.up, now)
		}
		if t.Change == Keep {
			m.live[key] = watched{w.sample, t.Next}
		} else {
			delete(m.live, key)
		}
		changes = append(changes, t)
	}
	return m.batch(now, changes)
}

// Watch serializes observations and deadline events under a single owner.
// Start a new watch on ownership transfer. The synchronous consumer must
// honor context cancellation and replace the entire set atomically.
func Watch(ctx context.Context, owner Fence, input <-chan Frame, publish func(context.Context, ReviewBatch) error) (err error) {
	return WatchPrepared(ctx, owner, input, func(f Frame, _ int64) (Frame, error) { return f, nil }, publish)
}

// WatchPrepared serializes host validation with review. A failed conversion
// revokes the previous set through the same shutdown path as a stale frame.
// The converter receives the trusted watch clock and must not block.
func WatchPrepared[T any](ctx context.Context, owner Fence, input <-chan T, prepare func(T, int64) (Frame, error), publish func(context.Context, ReviewBatch) error) (err error) {
	if !owner.valid() || input == nil || prepare == nil || publish == nil {
		return ErrInvalid
	}
	m := monitor{fence: owner}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		err = errors.Join(err, publish(shutdown, ReviewBatch{Fence: m.fence, Sequence: m.sequence, Reset: true}))
	}()
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now().Unix()
		if now < m.last {
			return ErrStale
		}
		if m.next != 0 && now >= m.next {
			if err := publish(ctx, m.tick(now)); err != nil {
				return err
			}
			continue
		}
		var wake <-chan time.Time
		if m.next != 0 {
			// Recheck the wall clock on long waits. A forward jump must not
			// leave the monitor asleep for a whole lease.
			delay := min(time.Until(time.Unix(m.next, 0)), time.Second)
			if timer == nil {
				timer = time.NewTimer(delay)
			} else {
				timer.Reset(delay)
			}
			wake = timer.C
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
			continue
		case raw, open := <-input:
			if !open {
				return nil
			}
			now = time.Now().Unix()
			if now < m.last {
				return ErrStale
			}
			// When both inputs become ready, expiration wins the tie.
			if m.next != 0 && now >= m.next {
				if err := publish(ctx, m.tick(now)); err != nil {
					return err
				}
				now = time.Now().Unix()
			}
			frame, err := prepare(raw, now)
			if err != nil {
				return err
			}
			batch, err := m.accept(frame, now)
			if err != nil {
				return err
			}
			if err = publish(ctx, batch); err != nil {
				return err
			}
		}
	}
}
