package runtimehost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sync"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
)

// Every reply names the currently committed inventory. Never include a path,
// a credential, raw stderr, or information from an uncommitted candidate.
type ModuleChangeResult struct {
	Schema, Action, Outcome, Reason string
	Inventory                       ModuleInventory
}

func readModuleFrame(in io.Reader) (ModuleRequest, []byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(in, size[:]); err != nil {
		return ModuleRequest{}, nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > (16<<20)+(64<<10)+1+ed25519.SignatureSize {
		return ModuleRequest{}, nil, operation.ErrInvalid
	}
	body := &io.LimitedReader{R: in, N: int64(n)}
	q, pkg, err := readModuleRequest(body)
	if err != nil || body.N != 0 {
		return ModuleRequest{}, nil, operation.ErrInvalid
	}
	return q, pkg, nil
}

// LiveModuleCatalog owns a trusted, interruptible local pipe. Close must
// interrupt blocked reads. A clean EOF stops the session and its processes.
func LiveModuleCatalog(ctx context.Context, root string, in io.ReadCloser, emit func(any) error) error {
	if in == nil || emit == nil {
		return operation.ErrInvalid
	}
	defer in.Close()
	detach := context.AfterFunc(ctx, func() { in.Close() })
	defer detach()
	q, pkg, err := readModuleFrame(in)
	if err != nil || q.Action != "run" {
		return operation.ErrInvalid
	}
	return catalogCommand(ctx, root, q, pkg, in, emit)
}

// The service stays bound to its profile owner for the entire fleet lease.
// Only replacement of this profile's group pauses its periodic health pass.
type liveProfile struct {
	mu     sync.Mutex
	name   string
	source modulehost.LiveSource
	group  *moduleSet
	sup    *modulehost.TrustSupervisor
	send   func(any) error
}

func (s *liveProfile) RequiredProfile() string { return s.name }

func (s *liveProfile) discover(ctx context.Context, p ModulePlan) error {
	var regs []modulehost.Registration
	observe := make(map[string]bool)
	for _, slot := range p.Slots {
		if slot.Profile == s.name {
			regs = append(regs, slot.registration(s.sup))
			observe[slot.ID] = slot.Observe
		}
	}
	if len(regs) == 0 {
		return nil
	}
	g, err := modulehost.DiscoverPilot(ctx, s.name, regs)
	if err != nil {
		return err
	}
	s.group = &moduleSet{Group: g, sup: s.sup, observe: observe, source: s.source, send: s.send}
	return nil
}

func (s *liveProfile) Start(ctx context.Context) error {
	if s.group == nil {
		return nil
	}
	s.group.source = s.source
	return s.group.Start(ctx)
}
func (s *liveProfile) Check(ctx context.Context) error {
	if !s.mu.TryLock() {
		return ctx.Err()
	} // the bounded change performs its own checks
	defer s.mu.Unlock()
	if s.group == nil {
		return ctx.Err()
	}
	return s.group.Check(ctx)
}
func (s *liveProfile) Stop(ctx context.Context) error {
	if s.group == nil {
		return nil
	}
	return s.group.Stop(ctx)
}
func (s *liveProfile) Close() error {
	if s.group == nil {
		return nil
	}
	g := s.group
	s.group = nil
	return g.Close()
}
func (s *liveProfile) retire(ctx context.Context) error {
	stop, done := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer done()
	return errors.Join(s.Stop(stop), s.Close())
}

// Keep provisional counters private. The old installation remains on disk
// until its replacement has passed both IPC readiness and initial replay.
func (s *liveProfile) trial(ctx context.Context, plan ModulePlan) error {
	if err := s.discover(ctx, plan); err != nil {
		return err
	}
	if s.group == nil {
		return ctx.Err()
	}
	s.group.send = func(any) error { return nil }
	if err := s.Start(ctx); err != nil {
		return errors.Join(err, s.Close())
	}
	if err := s.group.Check(ctx); err != nil {
		return errors.Join(err, s.retire(ctx))
	}
	s.group.send = s.send
	return nil
}

func (s *liveProfile) report() error {
	if s.group == nil {
		return s.send(ModuleEvent{Schema: "vpnguard.core-modules.v1", Scope: s.name})
	}
	return s.send(s.group.last)
}

type liveCatalog struct {
	drain    func(context.Context) error
	current  moduleCatalog
	root     string
	dir      *os.File
	plan     ModulePlan
	sup      *modulehost.TrustSupervisor
	services map[string]*liveProfile
	send     func(any) error
}

func (c *liveCatalog) result(action, outcome, reason string) error {
	return c.send(ModuleChangeResult{Schema: "vpnguard.core-module-change.v1", Action: action, Outcome: outcome, Reason: reason, Inventory: c.current.inventory()})
}

func (c *liveCatalog) serve(ctx context.Context, in io.ReadCloser) error {
	detach := context.AfterFunc(ctx, func() { in.Close() })
	defer detach()
	if err := c.result("run", "ready", ""); err != nil {
		return err
	}
	for {
		q, pkg, err := readModuleFrame(in)
		if ctx.Err() != nil || errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if q.TrustDir != c.plan.TrustDir || q.AnchorDir != c.plan.AnchorDir || q.Domain != c.plan.Domain || !bytes.Equal(q.Authority, c.plan.Authority) {
			return rpc.Denied
		}
		switch q.Action {
		case "inspect":
			err = c.result(q.Action, "current", "")
		case "run", "init":
			err = c.result(q.Action, "rejected", "action")
		default:
			err = c.apply(ctx, q, pkg)
		}
		if err != nil {
			return err
		}
	}
}

func (m moduleCatalog) live(ctx context.Context, root string, dir *os.File, p ModulePlan, profiles []string, sup *modulehost.TrustSupervisor, in io.ReadCloser, emit func(any) error) error {
	initial, err := m.check(ctx, root, dir.Name(), p, profiles, sup, false)
	if err != nil {
		return err
	}
	send := serialize(emit)
	c := liveCatalog{current: m, root: root, dir: dir, plan: p, sup: sup, services: make(map[string]*liveProfile), send: send}
	var services []Service
	for _, scope := range profiles {
		s := &liveProfile{name: scope, sup: sup, send: send}
		if err := s.discover(ctx, initial); err != nil {
			return err
		}
		services = append(services, s)
		c.services[scope] = s
	}
	return runWithBoot(ctx, root, true, services, monitored(send), func(e FleetEvent) error { return send(e) },
		func(work context.Context, owners []*pilot.Owner, _ pilot.Inventory) error {
			c.drain = func(call context.Context) error { return c.current.drain(call, dir, profiles, owners) }
			return c.serve(work, in)
		}, func(boot context.Context, owners []*pilot.Owner) error {
			return c.current.drain(boot, dir, profiles, owners)
		})
}

func (c *liveCatalog) validate(q ModuleRequest, pkg []byte) string {
	if c.services[q.Profile] == nil {
		return "profile"
	}
	if q.Base != c.current.Revision {
		return "revision"
	}
	var target *member
	enabled := make(map[string]bool)
	for i := range c.current.Members {
		m := &c.current.Members[i]
		if m.Profile != q.Profile {
			continue
		}
		if m.ID == q.ID {
			target = m
		}
		enabled[m.ID] = m.Enabled
		if slices.Contains(m.Requires, q.ID) && (q.Action == "remove" || q.Action == "disable" && m.Enabled) {
			return "dependency"
		}
	}
	if (target == nil) != (q.Action == "install") {
		return "installation"
	}
	if target == nil && len(c.current.Members) >= modulehost.MaxRegistrations {
		return "capacity"
	}
	if q.Action == "enable" && target.Enabled || q.Action == "disable" && !target.Enabled {
		return "state"
	}
	required, observe := q.Requires, q.Observe
	if target != nil {
		required, observe = target.Requires, target.Observe
	}
	if q.Action == "install" || q.Action == "enable" {
		for i, id := range required {
			if !enabled[id] || slices.Contains(required[:i], id) {
				return "dependency"
			}
		}
	}
	if len(pkg) > 0 {
		m, err := c.sup.VerifyPilotPackage(pkg, observe)
		if err != nil {
			return "package"
		}
		if target != nil && !newerRelease(m.Version, target.Version) {
			return "version"
		}
	}
	return ""
}

// Other profiles remain locked and running. Recheck all path boundaries and
// the aggregate size limit, but only read intent locks for the stopped scope.
func (c *liveCatalog) prepare(ctx context.Context, m moduleCatalog, scope string) (ModulePlan, error) {
	all := c.plan
	var subset moduleCatalog
	for _, entry := range m.Members {
		all.Slots = append(all.Slots, entry.slot(c.dir.Name()))
		if entry.Profile == scope {
			subset.Members = append(subset.Members, entry)
		}
	}
	if err := checkLocations(c.root, all); err != nil {
		return ModulePlan{}, err
	}
	b, err := json.Marshal(all)
	if err != nil || len(b) > 128<<10 {
		return ModulePlan{}, operation.ErrInvalid
	}
	return subset.check(ctx, c.root, c.dir.Name(), c.plan, []string{scope}, c.sup, false)
}

func (c *liveCatalog) apply(ctx context.Context, q ModuleRequest, pkg []byte) error {
	if reason := c.validate(q, pkg); reason != "" {
		return c.result(q.Action, "rejected", reason)
	}
	s := c.services[q.Profile]
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.retire(ctx); err != nil {
		return err
	}
	trial, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	next := c.current
	next.Members = slices.Clone(c.current.Members)
	plan, err := c.prepare(trial, c.current, q.Profile)
	if err != nil {
		return err
	}
	err = next.change(c.dir.Name(), c.sup, q, pkg)
	if err == nil {
		var proposal ModulePlan
		proposal, err = c.prepare(trial, next, q.Profile)
		if err == nil && q.Action == "install" && q.Observe {
			// A provisional subscriber can acknowledge a snapshot before
			// publication. On crash the old catalog must retire its cursor.
			c.current.Retired = []retiredCursor{next.Members[len(next.Members)-1].cursor()}
			if e := publishCatalog(c.dir, c.current); e != nil {
				return e
			}
		}
		if err == nil {
			err = s.trial(trial, proposal)
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		restore, done := context.WithTimeout(ctx, timeout)
		defer done()
		if e := s.trial(restore, plan); e != nil {
			return errors.Join(err, e)
		}
		if e := c.drain(restore); e != nil {
			return e
		}
		if e := c.current.reclaim(c.dir); e != nil {
			return e
		}
		if e := s.report(); e != nil {
			return e
		}
		reason := "activation"
		switch {
		case errors.Is(err, rpc.Incompatible):
			reason = "incompatible"
		case errors.Is(err, manifest.ErrDependency):
			reason = "dependency"
		case errors.Is(err, context.DeadlineExceeded):
			reason = "timeout"
		}
		return c.result(q.Action, "restored", reason)
	}
	if err := trial.Err(); err != nil {
		return err
	}
	// The catalog is the single source of truth after any crash. A failed
	// fsync after rename has uncertain outcome: stop, never guess or reclaim.
	if err := publishCatalog(c.dir, next); err != nil {
		return err
	}
	c.current = next
	if err := c.drain(ctx); err != nil {
		return err
	}
	if err := next.reclaim(c.dir); err != nil {
		return err
	}
	if err := s.report(); err != nil {
		return err
	}
	return c.result(q.Action, "committed", "")
}
