package main

import (
	"sync"
	"testing"
	"time"
)

func TestConcurrentEventSubscription(t *testing.T) {
	isolateSubscribers(t)

	const count = 16
	start := make(chan struct{})
	received := make(chan int, count)
	var workers sync.WaitGroup
	for id := 0; id < count; id++ {
		workers.Add(1)
		go func(id int) {
			defer workers.Done()
			<-start
			Subscribe(func(ev, data string) {
				if ev == "test.complete" && data == "ready" {
					received <- id
				}
			})
			Emit("test.progress", "")
		}(id)
	}
	close(start)
	workers.Wait()
	Emit("test.complete", "ready")
	deadline := time.After(2 * time.Second)
	seen := make(map[int]bool)
	for len(seen) < count {
		select {
		case id := <-received:
			if seen[id] {
				t.Fatalf("subscriber %d received the event twice", id)
			}
			seen[id] = true
		case <-deadline:
			t.Fatalf("only %d of %d subscribers received the event", len(seen), count)
		}
	}
}

func isolateSubscribers(t *testing.T) {
	t.Helper()
	subsMu.Lock()
	original := subs
	subs = nil
	subsMu.Unlock()
	t.Cleanup(func() {
		subsMu.Lock()
		subs = original
		subsMu.Unlock()
	})
}

func TestSlowSubscriberKeepsRouteChanges(t *testing.T) {
	isolateSubscribers(t)
	started, release := make(chan struct{}), make(chan struct{})
	received := make(chan moduleEvent, 2)
	var unblock sync.Once
	t.Cleanup(func() { unblock.Do(func() { close(release) }) })
	Subscribe(func(ev, data string) {
		event := moduleEvent{kind: ev, data: data}
		if ev == "test.start" {
			close(started)
			<-release
		} else if event.changesRoutes() {
			received <- event
		}
	})
	other := make(chan struct{})
	Subscribe(func(ev, _ string) {
		if ev == "test.start" {
			close(other)
		}
	})
	Emit("test.start", "")
	deadline := time.After(2 * time.Second)
	for _, ready := range []<-chan struct{}{started, other} {
		select {
		case <-ready:
		case <-deadline:
			t.Fatal("blocked subscriber prevented independent delivery")
		}
	}

	cursor := controllerEvents.page("").Cursor
	for i := 0; i < 3; i++ {
		Emit("routes.changed", "awg")
	}
	for i := 0; i < 4*pendingEventsPerSubscriber; i++ {
		Emit("test.progress", "")
	}
	Emit("exit.changed", "wg")
	for i := 0; i < 4*pendingEventsPerSubscriber; i++ {
		Emit("test.progress", "")
	}
	subsMu.Lock()
	pending := len(subs[0].pending)
	var routeEvents []moduleEvent
	for _, event := range subs[0].pending {
		if event.changesRoutes() {
			routeEvents = append(routeEvents, event)
		}
	}
	subsMu.Unlock()
	if pending != pendingEventsPerSubscriber || len(routeEvents) != 2 {
		t.Fatalf("unexpected queue: %d pending, route notifications %v", pending, routeEvents)
	}
	if history := controllerEvents.page(cursor); history.Reset || len(history.Events) != 4 {
		t.Fatalf("diagnostic history lost events during coalescing: %+v", history)
	}

	unblock.Do(func() { close(release) })
	for _, want := range []moduleEvent{{"routes.changed", "awg"}, {"exit.changed", "wg"}} {
		select {
		case event := <-received:
			if event != want {
				t.Fatalf("received %+v, want %+v", event, want)
			}
		case <-deadline:
			t.Fatalf("subscriber missed %+v", want)
		}
	}
}
