package probe

import (
	"context"
	"sync"

	"vpnguard/internal/work"
)

// Key identifies a pinned interface and target pair.
type Key struct{ Interface, Target string }

const MaxConcurrent = 4

type Engine struct {
	probes work.KeyedFlight[Key, HTTP]
	init   sync.Once
	slots  chan struct{}
}

func NewEngine() *Engine { return &Engine{} }
func (e *Engine) Measure(ctx context.Context, key Key, run func() HTTP) HTTP {
	e.init.Do(func() { e.slots = make(chan struct{}, MaxConcurrent) })
	result, err := e.probes.DoContext(ctx, key, func() HTTP {
		select {
		case e.slots <- struct{}{}:
			defer func() { <-e.slots }()
		case <-ctx.Done():
			return HTTP{ExitCode: -1}
		}
		if ctx.Err() != nil {
			return HTTP{ExitCode: -1}
		}
		return run()
	})
	if err != nil {
		return HTTP{ExitCode: -1}
	}
	return result
}
