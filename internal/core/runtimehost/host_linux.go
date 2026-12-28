package runtimehost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/state"
)

// Service is an optional, locally provisioned dependency. Hooks must honor
// their deadlines. Run consumes the service even if the profile fails to open.
type Service interface {
	Start(context.Context) error
	Check(context.Context) error
	Stop(context.Context) error
	Close() error
}

// ProfileService is a dependency bound to one managed scope. Services
// without a profile (for example shared local infrastructure) are global.
type ProfileService interface {
	Service
	RequiredProfile() string
}

type Event struct {
	Schema     string       `json:"schema"`
	State      kernel.State `json:"state"`
	Revision   uint64       `json:"revision"`
	Generation uint64       `json:"generation"`
}

// ProfileState names the verified generation and revision of one scope.
type ProfileState struct {
	Scope      string `json:"scope"`
	Revision   uint64 `json:"revision"`
	Generation uint64 `json:"generation"`
}

type FleetEvent struct {
	Schema   string         `json:"schema"`
	State    kernel.State   `json:"state"`
	Profiles []ProfileState `json:"profiles"`
}

// The inventory, SQLite lock, recovery barrier and workers are shared by
// both offline commands and the long-running supervisor.
func withProfiles(ctx context.Context, root string, fleet bool, policy pilot.Maintenance, use func(context.Context, []string, []*pilot.Owner) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	names, err := profileNames(root, fleet)
	if err != nil {
		return err
	}
	owners := make([]*pilot.Owner, len(names))
	for i, name := range names {
		opts, pool := profileLayout(root, name, fleet)
		if i == 0 {
			err = checkLayout(root, opts, pool)
		} else {
			err = checkPool(pool)
		}
		if err != nil {
			return err
		}
		owners[i], err = pilot.New(opts, pool)
		if err != nil {
			return err
		}
	}
	return pilot.WithMaintenance(ctx, policy, func(work context.Context) error { return use(work, names, owners) }, owners...)
}

// Run retains the original directory layout and v1 event schema.
func Run(ctx context.Context, root string, service Service, notify func(Event) error) error {
	var deps []Service
	if service != nil {
		deps = []Service{service}
	}
	var emit func(FleetEvent) error
	if notify != nil {
		emit = func(event FleetEvent) error {
			p := event.Profiles[0]
			return notify(Event{Schema: "vpnguard.core-pilot.v1", State: event.State, Revision: p.Revision, Generation: p.Generation})
		}
	}
	return run(ctx, root, false, deps, pilot.Maintenance{}, emit, nil)
}

// RunFleet starts required services in the caller's dependency order. A
// successful Start requires Stop, including on a later health failure. Close
// consumes accepted handles even when the directory fails to open.
// Stop and Close run in reverse order while the directory remains locked.
// At most MaxServices handles are accepted. Callers retain oversized lists.
func RunFleet(ctx context.Context, root string, services []Service, notify func(FleetEvent) error) error {
	return run(ctx, root, true, services, pilot.Maintenance{}, notify, nil)
}

// RunMaintainedFleet keeps the existing fleet protocol and adds an
// independent, trusted reporting hook and optional backup schedule.
func RunMaintainedFleet(ctx context.Context, root string, services []Service, policy pilot.Maintenance, notify func(FleetEvent) error) error {
	return run(ctx, root, true, services, policy, notify, nil)
}

const MaxServices = 64

// A nil pointer inside an interface must not be passed to any hook.
// Reject duplicate service handles without closing the same handle twice.
func serviceList(input []Service) ([]Service, error) {
	if len(input) > MaxServices {
		return nil, operation.ErrInvalid
	}
	var err error
	seen := make(map[Service]bool, len(input))
	var services []Service
	for _, s := range input {
		v := reflect.ValueOf(s)
		if !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil() {
			err = operation.ErrInvalid
			continue
		}
		if v.Kind() == reflect.Pointer {
			if seen[s] {
				err = operation.ErrConflict
				continue
			}
			seen[s] = true
		}
		services = append(services, s)
	}
	return services, err
}

// RunAuthorizedFleet gives a trusted, authenticated transport a scoped handle
// only after recovery and mandatory service startup. Neither the inventory nor
// raw owners are published to the session. Source must be bound by the host,
// never taken from request fields. The handler must return on cancellation.
func RunAuthorizedFleet(ctx context.Context, root string, services []Service, policy pilot.Maintenance, source pilot.AccessSource, handle func(context.Context, *pilot.AuthorizedFleet) error) error {
	if source == nil || handle == nil {
		return run(ctx, root, true, services, policy, nil, nil)
	}
	return run(ctx, root, true, services, policy, func(FleetEvent) error { return nil }, authorizedSession(source, handle))
}

type fleetSession func(context.Context, []*pilot.Owner, pilot.Inventory) error

func authorizedSession(source pilot.AccessSource, handle func(context.Context, *pilot.AuthorizedFleet) error) fleetSession {
	return func(ctx context.Context, owners []*pilot.Owner, inventory pilot.Inventory) error {
		fleet, err := pilot.NewFleetWithInventory(func(name string) (pilot.Access, bool) {
			if ctx.Err() != nil {
				return pilot.Access{}, false
			}
			return source(name)
		}, inventory, owners...)
		if err != nil {
			return err
		}
		return handle(ctx, fleet)
	}
}

func run(ctx context.Context, root string, fleet bool, input []Service, policy pilot.Maintenance, notify func(FleetEvent) error, serve fleetSession) (err error) {
	return runWithBoot(ctx, root, fleet, input, policy, notify, serve, nil)
}

type beforeReady func(context.Context, []*pilot.Owner) error

func runWithBoot(ctx context.Context, root string, fleet bool, input []Service, policy pilot.Maintenance, notify func(FleetEvent) error, serve fleetSession, prepare beforeReady) (err error) {
	services, err := serviceList(input)
	started := 0
	shutdown := func() error {
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		var result error
		for i := started - 1; i >= 0; i-- {
			if e := services[i].Stop(stop); e != nil {
				result = errors.Join(result, fmt.Errorf("stop service %d: %w", i, e))
			}
		}
		for i := len(services) - 1; i >= 0; i-- {
			if e := services[i].Close(); e != nil {
				result = errors.Join(result, fmt.Errorf("close service %d: %w", i, e))
			}
		}
		return errors.Join(result, stop.Err())
	}
	if err != nil || notify == nil {
		if err == nil {
			err = operation.ErrInvalid
		}
		return errors.Join(err, shutdown())
	}
	var event FleetEvent
	consumed := false
	err = withProfiles(ctx, root, fleet, policy, func(ctx context.Context, names []string, owners []*pilot.Owner) (err error) {
		consumed = true
		defer func() { err = errors.Join(err, shutdown()) }()
		// Preflight all bindings before the first Start. A valid installation
		// credential alone does not grant ownership of a foreign profile.
		for i, service := range services {
			bound, ok := service.(ProfileService)
			if !ok {
				continue
			}
			index, found := slices.BinarySearch(names, bound.RequiredProfile())
			if !found {
				return fmt.Errorf("service %d outside inventory: %w", i, operation.ErrInvalid)
			}
			// Only the private module adapter can consume the read-only
			// stream of the profile checked above. Never hand a service
			// the raw owner table or a caller-selected cross-profile handle.
			switch group := service.(type) {
			case *moduleSet:
				group.source = owners[index]
			case *liveProfile:
				group.source = owners[index]
			}
		}
		profiles := make([]ProfileState, len(owners))
		check := func(call context.Context) error {
			for i, s := range services {
				if e := call.Err(); e != nil {
					return e
				}
				if e := s.Check(call); e != nil {
					return fmt.Errorf("check service %d: %w", i, e)
				}
			}
			for i, o := range owners {
				status := o.Status()
				d, desired := status.Views.Get(state.Desired)
				v, observed := status.Views.Get(state.Observed)
				if !status.Ready || !desired || !observed || v.Digest != d.Digest {
					return fmt.Errorf("%s: %w", names[i], state.ErrUnverified)
				}
				profiles[i] = ProfileState{Scope: names[i], Revision: d.Version.Revision, Generation: d.Version.Generation}
			}
			return call.Err()
		}
		// Each pass has one shared deadline, independent of service count.
		boot, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		for i, s := range services {
			if err = boot.Err(); err != nil {
				return err
			}
			if err = s.Start(boot); err != nil {
				return fmt.Errorf("start service %d: %w", i, err)
			}
			started++
		}
		if prepare != nil {
			if err = prepare(boot, owners); err != nil {
				return err
			}
		}
		if err = check(boot); err != nil {
			return err
		}
		cancel()
		event = FleetEvent{Schema: "vpnguard.core-fleet.v1", State: kernel.Ready, Profiles: slices.Clone(profiles)}
		ready := event
		ready.Profiles = slices.Clone(event.Profiles)
		if err = notify(ready); err != nil {
			return err
		}
		// Join the session before shutting down dependencies or releasing
		// the SQLite lock. Health and storage checks continue during requests.
		var finished chan error
		if serve != nil {
			work, stop := context.WithCancel(ctx)
			result := make(chan error, 1)
			finished = result
			inventory := func(scope string) (pilot.ModuleSummary, bool) {
				for _, service := range services {
					if group, ok := service.(*moduleSet); ok && group.RequiredProfile() == scope {
						if summary := group.summary.Load(); summary != nil {
							return *summary, true
						}
					}
				}
				return pilot.ModuleSummary{}, false
			}
			go func() { result <- serve(work, owners, inventory); close(result) }()
			defer func() {
				stop()
				if e := <-result; e != nil && !errors.Is(e, context.Canceled) {
					err = errors.Join(err, e)
				}
			}()
		}
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case result := <-finished:
				return result
			case <-tick.C:
				call, done := context.WithTimeout(ctx, timeout)
				err = check(call)
				done()
				if ctx.Err() != nil {
					return nil
				}
				if err != nil {
					return err
				}
			}
		}
	})
	if !consumed {
		return errors.Join(err, shutdown())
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
	return set(ctx, root, false, "home", base, parallel, timeoutMS, token)
}

// SetProfile serializes an offline change with startup and recovery of all
// scopes. Never apply to a subset when the rest of the inventory is unsafe.
func SetProfile(ctx context.Context, root, scope string, base uint64, parallel uint16, timeoutMS uint32, token string) error {
	return set(ctx, root, true, scope, base, parallel, timeoutMS, token)
}

func set(ctx context.Context, root string, fleet bool, scope string, base uint64, parallel uint16, timeoutMS uint32, token string) error {
	return withProfiles(ctx, root, fleet, pilot.Maintenance{}, func(ctx context.Context, names []string, owners []*pilot.Owner) error {
		_, ok := slices.BinarySearch(names, scope)
		if !ok {
			return operation.ErrInvalid
		}
		// Private local command: directory ownership has already been
		// checked. Grant only the requested scope for this one edit.
		until := time.Now().Add(timeout)
		local := pilot.Access{Scope: scope, Actor: fmt.Sprintf("uid.%d", os.Geteuid()), Revision: 1, Expires: until, Rights: pilot.ViewProfile | pilot.ApplyPolicy}
		f, err := pilot.NewAuthorizedFleet(func(name string) (pilot.Access, bool) {
			return local, name == scope && ctx.Err() == nil
		}, owners...)
		if err != nil {
			return err
		}
		req := config.Request{ExpectedRevision: base, Reason: "adjust simulated pool limits",
			Settings: config.Settings{Schema: 1, Parallel: parallel, TimeoutMS: timeoutMS}}
		plan, err := f.Preview(ctx, scope, req)
		// A retry of an already committed intent has a stale base. Submit
		// looks up the key first, then rejects all other stale intents.
		if err != nil && !errors.Is(err, config.ErrConflict) {
			return err
		}
		results, err := f.Submit(ctx, scope, pilot.Submission{Token: token,
			Request: req, Digest: plan.Digest, Deadline: until})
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
