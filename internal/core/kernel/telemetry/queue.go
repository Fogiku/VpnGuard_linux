// Package telemetry holds one subscriber's lossy, latest-value queue.
// Durable policy events must use the transactional subscription path.
package telemetry

import (
	"slices"
	"sync"
	"time"

	"vpnguard/contracts/events"
)

// Sample is a trusted host's opaque, already classified observation. Each
// queue belongs to one profile and one producer. No global order is implied.
type Sample struct {
	Object    string
	Sequence  int64
	Timestamp time.Time
	Data      []byte
}

type Loss struct{ Coalesced, Expired, Evicted, Rejected uint64 }

type Queue struct {
	mu                       sync.Mutex
	items                    []Sample
	maxCount, maxBytes, used int
	maxAge                   time.Duration
	last                     int64
	loss                     Loss
	now                      func() time.Time
}

func New(count, bytes int, age time.Duration) (*Queue, error) {
	if count < 1 || count > 1024 || bytes < 1 || bytes > 16<<20 || age <= 0 {
		return nil, events.ErrInvalid
	}
	return &Queue{maxCount: count, maxBytes: bytes, maxAge: age, now: time.Now}, nil
}

func size(s Sample) int { return len(s.Object) + len(s.Data) }
func (q *Queue) remove(i int) Sample {
	s := q.items[i]
	q.items = slices.Delete(q.items, i, i+1)
	q.used -= size(s)
	return s
}

func (q *Queue) expire(now time.Time) {
	// Observation timestamps can be out of order across objects.
	q.items = slices.DeleteFunc(q.items, func(s Sample) bool {
		if s.Timestamp.After(now) || now.Sub(s.Timestamp) > q.maxAge {
			q.used -= size(s)
			q.loss.Expired++
			return true
		}
		return false
	})
}

// Offer never calls the consumer or holds a database handle. The byte limit
// covers object IDs and payloads; the count limit bounds metadata separately.
func (q *Queue) Offer(s Sample) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	q.expire(now)
	if !events.ValidID(s.Object) || s.Sequence <= q.last || s.Sequence > events.MaxCounter || len(s.Data) == 0 || size(s) > q.maxBytes || s.Timestamp.After(now) || s.Timestamp.IsZero() || now.Sub(s.Timestamp) > q.maxAge {
		q.loss.Rejected++
		return false
	}
	for i, item := range q.items {
		if item.Object == s.Object {
			q.remove(i)
			q.loss.Coalesced++
			break
		}
	}
	for len(q.items) >= q.maxCount || q.used+size(s) > q.maxBytes {
		q.remove(0)
		q.loss.Evicted++
	}
	s.Data = slices.Clone(s.Data)
	q.items = append(q.items, s)
	q.used += size(s)
	q.last = s.Sequence
	return true
}

// Take is for the trusted dispatcher. Recheck access before forwarding.
func (q *Queue) Take() (Sample, bool, Loss) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expire(q.now())
	if len(q.items) == 0 {
		return Sample{}, false, q.loss
	}
	return q.remove(0), true, q.loss
}
