package runtimehost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/workflow"
)

// Service is an optional, locally provisioned dependency. Hooks must honor
// their deadlines. Run consumes the service even if the profile fails to open.
type Service interface {
	Start(context.Context) error
	Check(context.Context) error
	Stop(context.Context) error
	Close() error
}

type Event struct {
	Schema     string       `json:"schema"`
	State      kernel.State `json:"state"`
	Revision   uint64       `json:"revision"`
	Generation uint64       `json:"generation"`
}

// withOwner uses the same recovery barrier for the long-running service and
// offline edits. On orderly shutdown stop dependent work before the owner.
// In the other direction a worker failure cancels and joins dependent work.
func withOwner(ctx context.Context, root string, use func(context.Context, *pilot.Owner) error) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	opts, pool := layout(root)
	if err = checkLayout(root, opts, pool); err != nil {
		return err
	}
	o, err := pilot.New(opts, pool)
	if err != nil {
		return err
	}
	life, stop := context.WithCancel(context.WithoutCancel(ctx))
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- o.Run(life)
		cancel()
	}()
	defer func() {
		stop()
		err = errors.Join(err, <-done)
	}()
	select {
	case <-work.Done():
		return work.Err()
	case <-time.After(timeout):
		return context.DeadlineExceeded
	case <-o.Ready():
		if err = work.Err(); err != nil {
			return err
		}
		return use(work, o)
	}
}

func bounded(ctx context.Context, hook func(context.Context) error) error {
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return errors.Join(hook(call), call.Err())
}

// Run publishes a verified snapshot at startup. No edits are accepted while
// the service owns the directory. Stopped acknowledges a clean release.
func Run(ctx context.Context, root string, service Service, notify func(Event) error) error {
	var event Event
	err := withOwner(ctx, root, func(ctx context.Context, o *pilot.Owner) (err error) {
		if notify == nil {
			return operation.ErrInvalid
		}
		if service != nil {
			if err = bounded(ctx, service.Start); err != nil {
				return err
			}
			defer func() {
				err = errors.Join(err, bounded(context.WithoutCancel(ctx), service.Stop))
			}()
			if err = bounded(ctx, service.Check); err != nil {
				return err
			}
		}
		s := o.Status()
		d, desired := s.Views.Get(state.Desired)
		v, observed := s.Views.Get(state.Observed)
		if !s.Ready || !desired || !observed || v.Digest != d.Digest {
			return state.ErrUnverified
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		event = Event{Schema: "vpnguard.core-pilot.v1", State: kernel.Ready, Revision: d.Version.Revision, Generation: d.Version.Generation}
		if err = notify(event); err != nil {
			return err
		}
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
				if !o.Status().Ready {
					return pilot.ErrNotReady
				}
				if service != nil {
					if err = bounded(ctx, service.Check); err != nil {
						return err
					}
				}
			}
		}
	})
	if service != nil {
		err = errors.Join(err, service.Close())
	}
	if err != nil {
		return err
	}
	event.State = kernel.Stopped
	return notify(event)
}

// Set is a single offline edit by the directory owner. The command key is
// public idempotency metadata. Neither identity nor epoch comes from the CLI.
func Set(ctx context.Context, root string, base uint64, parallel uint16, timeoutMS uint32, token string) error {
	return withOwner(ctx, root, func(ctx context.Context, o *pilot.Owner) error {
		req := config.Request{ExpectedRevision: base, Reason: "adjust simulated pool limits",
			Settings: config.Settings{Schema: 1, Parallel: parallel, TimeoutMS: timeoutMS}}
		plan, err := o.Preview(req)
		// A retry of an already committed intent has a stale base. Submit
		// looks up the key first, then rejects all other stale intents.
		if err != nil && !errors.Is(err, config.ErrConflict) {
			return err
		}
		results, err := o.Submit(ctx, workflow.Command{Actor: fmt.Sprintf("uid.%d", os.Geteuid()), Token: token,
			Request: req, Digest: plan.Digest, Deadline: time.Now().Add(timeout)})
		if err != nil {
			return err
		}
		result := <-results
		if result.Err != nil {
			return result.Err
		}
		if result.Phase != operation.Committed {
			return fmt.Errorf("pilot operation ended in %s", result.Phase)
		}
		return nil
	})
}
