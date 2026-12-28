package runtimehost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vpnguard/contracts/events"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
)

const ModulePlanSchema = "vpnguard.core-module-plan.v1"

// ModulePlan is supplied by the trusted local operator, never by a module or
// network peer. The pins are public. The signing key and probe credentials
// must stay outside the plan. Only preinstalled signed probe slots run here.
type ModulePlan struct {
	Schema, TrustDir, AnchorDir, Domain string
	Authority                           ed25519.PublicKey
	Slots                               []ModuleSlot
}

type ModuleSlot struct {
	installation           string // Only the catalog may supply a stable journal identity.
	Profile, ID, Directory string
	Credential             modulehost.Credential
	Requires               []string
	Observe                bool
}

// ModuleEvent is an aggregate per profile. No local paths, command data or
// security-sensitive deployment identifiers are copied to the report.
type ModuleEvent struct {
	Schema      string `json:"schema"`
	Scope       string `json:"scope"`
	Enabled     int    `json:"enabled"`
	Subscribers int    `json:"subscribers"`
	Starts      uint64 `json:"starts"`
	Deliveries  uint64 `json:"deliveries"`
}

// RunModulePilot runs the local test fixture only. It never substitutes
// reduced isolation for a stronger policy previously pinned by a slot.
func RunModulePilot(ctx context.Context, root string, in io.Reader, emit func(any) error) error {
	return runModules(ctx, root, in, emit, nil)
}

// RunAuthorizedModulePilot additionally serves one authenticated session while
// all streams and health checks are running. The host must bind the access
// source independently of the installation plan or command payload.
func RunAuthorizedModulePilot(ctx context.Context, root string, in io.Reader, emit func(any) error, source pilot.AccessSource, handle func(context.Context, *pilot.AuthorizedFleet) error) error {
	if source == nil || handle == nil {
		return operation.ErrInvalid
	}
	return runModules(ctx, root, in, emit, authorizedSession(source, handle))
}

func runModules(ctx context.Context, root string, in io.Reader, emit func(any) error, session fleetSession) (err error) {
	if in == nil || emit == nil {
		return operation.ErrInvalid
	}
	const limit = 128 << 10
	data, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(data) > limit {
		return operation.ErrInvalid
	}
	var p ModulePlan
	if json.Unmarshal(data, &p) != nil || p.Schema != ModulePlanSchema || len(p.Slots) == 0 || len(p.Slots) > modulehost.MaxRegistrations {
		return operation.ErrInvalid
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(bytes.TrimSuffix(data, []byte{'\n'}), canonical) {
		return operation.ErrInvalid
	}
	return runModulePlan(ctx, root, p, emit, session, nil)
}

func runModulePlan(ctx context.Context, root string, p ModulePlan, emit func(any) error, session fleetSession, prepare beforeReady) (err error) {
	if err = checkLocations(root, p); err != nil {
		return err
	}
	sup, err := modulehost.OpenSignedTrust(p.TrustDir, p.AnchorDir, p.Domain, p.Authority)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, sup.Close()) }()
	send := serialize(emit)
	registrations := make(map[string][]modulehost.Registration)
	var names []string
	for _, slot := range p.Slots {
		if _, ok := registrations[slot.Profile]; !ok {
			names = append(names, slot.Profile)
		}
		registrations[slot.Profile] = append(registrations[slot.Profile], slot.registration(sup))
	}
	slices.Sort(names)
	var services []Service
	for _, name := range names {
		group, e := modulehost.DiscoverPilot(ctx, name, registrations[name])
		if e != nil {
			return e
		}
		observers := make(map[string]bool)
		for _, slot := range p.Slots {
			if slot.Profile == name {
				observers[slot.ID] = slot.Observe
			}
		}
		services = append(services, &moduleSet{Group: group, sup: sup, observe: observers, send: send})
	}
	return runWithBoot(ctx, root, true, services, monitored(send), func(e FleetEvent) error { return send(e) }, session, prepare)
}

func checkLocations(root string, p ModulePlan) error {
	paths := []string{root, p.TrustDir, p.AnchorDir}
	for _, slot := range p.Slots {
		paths = append(paths, slot.Directory, slot.Credential.Dir)
	}
	for i, path := range paths {
		if checkRoot(path) != nil || private(path, true) != nil {
			return operation.ErrInvalid
		}
		for _, other := range paths[:i] {
			if strings.HasPrefix(path+"/", other+"/") || strings.HasPrefix(other+"/", path+"/") {
				return operation.ErrConflict
			}
		}
	}
	return nil
}

func (s ModuleSlot) registration(sup *modulehost.TrustSupervisor) modulehost.Registration {
	return modulehost.Registration{Installation: s.installation, ID: s.ID, Requires: s.Requires, Config: modulehost.ServiceConfig{
		Supervisor: sup, Directory: s.Directory, Profile: s.Profile, Credential: s.Credential,
		Call:   lifecycle.Call{ModuleID: "probe", OperationID: "boot", CorrelationID: "fleet"},
		Policy: lifecycle.Policy{CallTimeout: 2 * time.Second, InitialBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, MaxRestarts: 3},
		Allow: func(m rpc.Method, profile, id string) bool {
			if id != "probe" || profile != s.Profile {
				return false
			}
			switch m {
			case rpc.Start, rpc.Health, rpc.Stop:
				return true
			case rpc.PolicyEvent, rpc.PolicySnapshot:
				return s.Observe
			}
			return false
		},
	}}
}

// moduleSet owns only the worker lifetime. Group.Check remains the single
// owner of health checks and restart reservations, including dependencies.
type moduleSet struct {
	*modulehost.Group
	sup       *modulehost.TrustSupervisor
	observe   map[string]bool
	source    modulehost.LiveSource
	send      func(any) error
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	failed    chan error
	last      ModuleEvent
	delivered atomic.Uint64
	summary   atomic.Pointer[pilot.ModuleSummary]
}

// A successful empty read means all outstanding deliveries, including
// snapshots after a missed ACK, have crossed the durable receipt barrier.
type observedSource struct {
	modulehost.LiveSource
	id         string
	group      *modulehost.Group
	generation atomic.Uint32
	caught     chan<- struct{}
	count      *atomic.Uint64
}

func (s *observedSource) DeliverNext(ctx context.Context, q store.Subscription, after events.Position, receive func(context.Context, store.Delivery) (events.Position, error)) (bool, error) {
	delivered, err := s.LiveSource.DeliverNext(ctx, q, after, receive)
	if err == nil {
		if delivered {
			s.count.Add(1)
		} else {
			// Group.Check cannot replace this child while its delivery lock
			// is held. An old session cannot satisfy a new child's barrier.
			for _, status := range s.group.Status() {
				if status.ID == s.id && s.generation.Swap(status.Starts) != status.Starts {
					select {
					case s.caught <- struct{}{}:
					default:
					}
					break
				}
			}
		}
	}
	return delivered, err
}

func (g *moduleSet) attach(ctx context.Context, ids []string) error {
	// The host startup deadline ends immediately after readiness. Keep the
	// streams alive until Stop or Close joins them before stopping the group.
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	g.cancel = cancel
	g.failed = make(chan error, len(ids))
	caught := make(chan struct{}, 1)
	streams := make(map[string]*observedSource, len(ids))
	limits := store.ReplayLimits{MaxEvents: 32, MaxBytes: 64 << 10, MaxAge: time.Minute}
	for _, id := range ids {
		source := &observedSource{id: id, group: g.Group, LiveSource: g.source, caught: caught, count: &g.delivered}
		streams[id] = source
		g.wg.Go(func() {
			err := g.Follow(work, id, source, limits)
			if work.Err() == nil {
				g.failed <- errors.Join(rpc.Unavailable, err)
			}
		})
	}
	// Initial replay may itself lose the child. Keep supervising while
	// waiting, within the original startup deadline and durable retry budget.
	heartbeat := time.NewTicker(time.Second)
	defer heartbeat.Stop()
	caughtUp := func() bool {
		for _, status := range g.Status() {
			if s := streams[status.ID]; s != nil && (status.Starts == 0 || s.generation.Load() != status.Starts) {
				return false
			}
		}
		return true
	}
	for !caughtUp() {
		select {
		case <-heartbeat.C:
			if err := g.sup.Reload(); err != nil {
				return err
			}
			if err := g.Group.Check(ctx); err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		case err := <-g.failed:
			return err
		case <-caught:
		}
	}
	return nil
}

func (g *moduleSet) Check(ctx context.Context) error {
	if err := g.sup.Reload(); err != nil {
		return err
	}
	if err := g.Group.Check(ctx); err != nil {
		return err
	}
	event := ModuleEvent{Schema: "vpnguard.core-modules.v1", Scope: g.RequiredProfile()}
	var ids []string
	for _, s := range g.Status() {
		if !s.Enabled {
			continue
		}
		event.Enabled++
		if g.observe[s.ID] {
			ids = append(ids, s.ID)
		}
	}
	event.Subscribers = len(ids)
	if g.cancel == nil {
		if err := g.attach(ctx, ids); err != nil {
			return err
		}
	}
	select {
	case err := <-g.failed:
		return err
	default:
	}
	for _, s := range g.Status() {
		event.Starts += uint64(s.Starts)
	}
	event.Deliveries = g.delivered.Load()
	// Refresh the timestamp even when the counters have not changed.
	g.summary.Store(&pilot.ModuleSummary{Scope: event.Scope, Observed: time.Now(), Installed: len(g.observe), Enabled: event.Enabled, Subscribers: event.Subscribers, Starts: event.Starts, Deliveries: event.Deliveries})
	if event != g.last {
		if err := g.send(event); err != nil {
			return err
		}
		g.last = event
	}
	return ctx.Err()
}

func (g *moduleSet) join() {
	if g.cancel != nil {
		g.cancel()
		g.wg.Wait()
	}
}
func (g *moduleSet) Stop(ctx context.Context) error { g.join(); return g.Group.Stop(ctx) }
func (g *moduleSet) Close() error                   { g.join(); return g.Group.Close() }
