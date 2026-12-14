package work

import (
	"context"
	"sync"
	"sync/atomic"
)

// ForEach starts at most limit goroutines, stops dispatching on cancellation,
// and joins all admitted calls before returning. Indices are unique.
func ForEach(ctx context.Context, n, limit int, run func(int)) {
	if limit <= 0 {
		panic("invalid worker limit")
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(n, limit) {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				run(i)
			}
		})
	}
	wg.Wait()
}
