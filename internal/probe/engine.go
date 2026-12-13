package probe

import "sync"

// Engine shares only concurrent measurements with the exact same binding and
// target. Completed probes never certify a reconnect or a different service.
type Key struct{ Interface, Target string }
type request struct {
	done   chan struct{}
	result HTTP
}
type Engine struct {
	mu     sync.Mutex
	active map[Key]*request
}

func (e *Engine) Measure(key Key, run func() HTTP) HTTP {
	e.mu.Lock()
	if r := e.active[key]; r != nil {
		e.mu.Unlock()
		<-r.done
		return r.result
	}
	if e.active == nil {
		e.active = make(map[Key]*request)
	}
	r := &request{done: make(chan struct{})}
	e.active[key] = r
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.active, key)
		close(r.done)
		e.mu.Unlock()
	}()
	r.result = run()
	return r.result
}
