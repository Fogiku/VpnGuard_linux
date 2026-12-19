package kernel

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var states []State
	err := Run(ctx, func(s State) error {
		states = append(states, s)
		if s == Ready {
			cancel()
		}
		return nil
	})
	if err != nil || !slices.Equal(states, []State{Ready, Stopped}) {
		t.Fatalf("states=%v err=%v", states, err)
	}
}

func TestCancelledBeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := Run(ctx, func(State) error { t.Fatal("unexpected state"); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestNotificationFailure(t *testing.T) {
	for _, failure := range []State{Ready, Stopped} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		want := errors.New("closed output")
		err := Run(ctx, func(s State) error {
			cancel()
			if s == failure {
				return want
			}
			return nil
		})
		cancel()
		if err != want {
			t.Fatalf("failure at %s: got %v", failure, err)
		}
	}
}
