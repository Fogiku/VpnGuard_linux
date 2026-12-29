package modulehost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
)

// Registration identifies one independently provisioned slot. ID and
// Requires are host-local installation names, never RPC identities. In this
// pilot only a signed "probe" is executable. A file found outside these
// directories cannot register an installation or add a dependency.
type Registration struct {
	// Optional, host-assigned cursor namespace for installations whose
	// physical directory changes on every published revision.
	Installation string
	ID           string
	Requires     []string
	Config       ServiceConfig
}

const MaxRegistrations = 64

// Discover builds a single-use startup plan for one profile without calling
// module code or spending restart attempts. The host retains ownership of
// the supervisors, cgroup descriptors and trusted parent directories.
func Discover(ctx context.Context, profile string, entries []Registration) (*Group, error) {
	return discover(ctx, profile, entries, NewService)
}

// DiscoverPilot is limited to the local, signed test fixture. It never
// relaxes an isolation requirement previously pinned in the slot.
func DiscoverPilot(ctx context.Context, profile string, entries []Registration) (*Group, error) {
	return discover(ctx, profile, entries, NewPilotService)
}

type constructor func(ServiceConfig) (*Service, error)

func discover(ctx context.Context, profile string, entries []Registration, create constructor) (*Group, error) {
	if !rpc.ValidID(profile) || len(entries) == 0 || len(entries) > MaxRegistrations {
		return nil, rpc.Validation
	}
	regs := make(map[string]Registration, len(entries))
	for _, r := range entries {
		if r.Installation != "" && !rpc.ValidID(r.Installation) || !rpc.ValidID(r.ID) || r.Config.Profile != profile || len(r.Requires) >= MaxRegistrations {
			return nil, rpc.Validation
		}
		if _, ok := regs[r.ID]; ok {
			return nil, manifest.ErrDependency
		}
		r.Requires = slices.Sorted(slices.Values(r.Requires))
		for i, k := range r.Requires {
			if !rpc.ValidID(k) || i > 0 && k == r.Requires[i-1] {
				return nil, manifest.ErrDependency
			}
		}
		regs[r.ID] = r
	}
	// Local installation edges supplement, never replace, the signed
	// dependency constraints checked by lifecycle.Manager.Install.
	g := &Group{profile: profile, create: create}
	visiting := make(map[string]bool)
	ordered := make(map[string]int)
	var visit func(string) error
	visit = func(id string) error {
		if _, ok := ordered[id]; ok {
			return nil
		}
		r, ok := regs[id]
		if !ok || visiting[id] {
			return fmt.Errorf("%s: %w", id, manifest.ErrDependency)
		}
		visiting[id] = true
		slot := installation{id: id, identity: r.Installation, config: r.Config}
		for _, k := range r.Requires {
			if err := visit(k); err != nil {
				return err
			}
			slot.dependencies = append(slot.dependencies, ordered[k])
		}
		ordered[id] = len(g.slots)
		g.slots = append(g.slots, slot)
		return nil
	}
	ids := make([]string, 0, len(entries))
	for id := range regs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if err := visit(id); err != nil {
			return nil, err
		}
	}

	var seen, groups []os.FileInfo
	for i := range g.slots {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		slot := &g.slots[i]
		c := slot.config
		if !credentialPath(c.Directory) {
			return nil, rpc.Denied
		}
		dir, err := os.Lstat(c.Directory)
		if err != nil || !dir.IsDir() {
			return nil, rpc.Denied
		}
		for _, other := range seen {
			if os.SameFile(dir, other) {
				return nil, rpc.Conflict
			}
		}
		seen = append(seen, dir)
		state, err := LoadDesired(c.Directory)
		if err != nil {
			return nil, fmt.Errorf("%s intent: %w", slot.id, err)
		}
		if state.Desired.Profile != profile || c.Call.ModuleID != "probe" {
			return nil, rpc.Denied
		}
		slot.want = state.Desired
		r := Report{ID: slot.id, Status: lifecycle.Status{
			Generation: slot.want.Generation, Enabled: slot.want.Enabled, Health: lifecycle.Stopped,
			Failures: state.Failures, RetryAfter: state.RetryAfter, Exhausted: state.Exhausted,
		}}
		if slot.want.Enabled {
			for _, dep := range slot.dependencies {
				if !g.slots[dep].want.Enabled {
					return nil, fmt.Errorf("%s requires disabled %s: %w", slot.id, g.slots[dep].id, manifest.ErrDependency)
				}
			}
			if fd := c.Isolation.Cgroup; fd != nil {
				info, err := fd.Stat()
				if err != nil || !info.IsDir() {
					return nil, rpc.Denied
				}
				for _, other := range groups {
					if os.SameFile(info, other) {
						return nil, fmt.Errorf("%s shares a module cgroup: %w", slot.id, rpc.Conflict)
					}
				}
				groups = append(groups, info)
			}
			if _, err := create(c); err != nil {
				return nil, fmt.Errorf("%s isolation: %w", slot.id, err)
			}
			r.Version, err = preflight(ctx, c, state)
			if err != nil {
				return nil, fmt.Errorf("%s preflight: %w", slot.id, err)
			}
		}
		g.reports = append(g.reports, r)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return g, nil
}

// Check the same image, protocol and execution constraints as startup.
// No locks or executable descriptors are held between discovery and Start.
func preflight(ctx context.Context, c ServiceConfig, state State) (string, error) {
	if err := c.Credential.check(c.Directory, c.Profile); err != nil {
		return "", err
	}
	if state.Policy != (lifecycle.Policy{}) && state.Policy != c.Policy {
		return "", rpc.Conflict
	}
	if err := state.checkLaunch(c.Call, c.Allow, c.Isolation); err != nil {
		return "", err
	}
	if !c.Allow(rpc.Stop, c.Profile, c.Call.ModuleID) {
		return "", rpc.Denied
	}
	s := c.Supervisor
	if s.source != nil {
		if err := s.Reload(); err != nil {
			return "", err
		}
	}
	s.mu.Lock()
	keys, closed := s.keys, s.closed || s.revision == 0
	s.mu.Unlock()
	if closed {
		return "", rpc.Unavailable
	}
	instance, err := prepare(ctx, c.Directory, keys, state.Desired, c.Policy, c.Allow, c.Call, c.Isolation)
	if err != nil {
		return "", err
	}
	v := instance.Status().Version
	return v, errors.Join(instance.Close(), ctx.Err())
}
