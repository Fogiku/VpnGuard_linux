// Package kernel owns the lifecycle of the isolated Core test runtime.
package kernel

import "context"

type State string

const (
	Ready   State = "ready"
	Stopped State = "stopped"
)

// Run has no services or resource owners in stage 02. Ready only means
// the test runtime has started and cancellation is available.
func Run(ctx context.Context, notify func(State) error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := notify(Ready); err != nil {
		return err
	}
	<-ctx.Done()
	return notify(Stopped)
}
