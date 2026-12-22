package pilot

import (
	"context"
	"errors"
	"testing"
	"time"

	"vpnguard/internal/core/state"
)

func TestHistoryAdmissionAndShutdown(t *testing.T) {
	life, stop := context.WithCancel(t.Context())
	defer stop()
	obj, err := state.New(state.Key{Scope: "p", Type: "test", ID: "test"}, state.Owners{Desired: "config", Applied: "operation", Observed: "reader", Runtime: "services", Recovery: "journal"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	d := state.Record{Key: state.Key{Scope: "p", Type: "test", ID: "test"}, Version: state.Version{Generation: 1}, Kind: state.Desired, Owner: "config", Recorded: now, Digest: [32]byte{1}, Source: "test"}
	if err = obj.Publish(d, now); err != nil {
		t.Fatal(err)
	}
	d.Kind, d.Owner, d.Expires = state.Runtime, "services", now.Add(time.Minute)
	if err = obj.Publish(d, now); err != nil {
		t.Fatal(err)
	}
	o := &Owner{status: obj, life: life, opts: Options{Timeout: time.Minute}}
	ctx, release, err := o.beginRead(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = o.beginRead(t.Context()); !errors.Is(err, ErrQueueFull) {
		t.Fatal(err)
	}
	stop()
	select {
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal(ctx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("reader not cancelled")
	}
	o.drain()
	release()
	o.reads.Wait()
	if _, _, err = o.beginRead(t.Context()); !errors.Is(err, ErrNotReady) {
		t.Fatal(err)
	}
}
