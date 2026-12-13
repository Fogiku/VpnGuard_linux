package main

import (
	"slices"
	"sync"
)

const pendingEventsPerSubscriber = 64

type moduleEvent struct {
	kind string
	data string
}

func (e moduleEvent) changesRoutes() bool {
	return e.kind == "exit.changed" || e.kind == "routes.changed"
}

type eventSubscriber struct {
	handle  func(ev, data string)
	pending []moduleEvent
	running bool
}

var (
	subsMu sync.Mutex
	subs   []*eventSubscriber
)

func Subscribe(f func(ev, data string)) {
	subsMu.Lock()
	defer subsMu.Unlock()
	subs = append(subs, &eventSubscriber{handle: f})
}

func Emit(ev, data string) {
	subsMu.Lock()
	defer subsMu.Unlock()
	// The diagnostic history records each accepted event, including when a
	// subscriber's pending state notifications are coalesced or evicted.
	controllerEvents.record(ev, data)
	for _, sub := range subs {
		sub.enqueue(moduleEvent{kind: ev, data: data})
	}
}

// enqueue runs with subsMu held. Route listeners read current state, so one
// pending notification per kind and source is enough. On overflow, discard
// ordinary notifications first. A route notification always fits and triggers
// recompilation from current state even if an older notification was evicted.
func (s *eventSubscriber) enqueue(event moduleEvent) {
	if event.changesRoutes() && slices.Contains(s.pending, event) {
		return
	}
	if len(s.pending) == pendingEventsPerSubscriber {
		old := slices.IndexFunc(s.pending, func(e moduleEvent) bool { return !e.changesRoutes() })
		if old < 0 {
			if !event.changesRoutes() {
				return
			}
			old = 0
		}
		s.pending = slices.Delete(s.pending, old, old+1)
	}
	s.pending = append(s.pending, event)
	if !s.running {
		s.running = true
		workers.Go(s.deliver)
	}
}

func (s *eventSubscriber) deliver() {
	for {
		subsMu.Lock()
		if len(s.pending) == 0 {
			s.running = false
			subsMu.Unlock()
			return
		}
		event := s.pending[0]
		s.pending = slices.Delete(s.pending, 0, 1)
		subsMu.Unlock()
		s.handle(event.kind, event.data)
	}
}
