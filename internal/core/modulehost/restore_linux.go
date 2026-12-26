// Package modulehost joins the verified package store to the lifecycle and
// pipe adapters. The production Core command does not import this pilot.
package modulehost

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"

	"vpnguard/contracts/events"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/moduleipc"
	"vpnguard/internal/core/moduleloader"
)

// Desired belongs to the trusted control plane. Pin the entire signed
// manifest including the artifact hash, permissions and resource limits.
// Installed bytes alone never imply authorization to start a module.
type Desired struct {
	Profile        string
	Generation     uint64
	ManifestSHA256 [32]byte
	Enabled        bool
}

type Instance struct {
	store     *moduleloader.Store
	installed *moduleloader.Installed
	process   *moduleipc.Process
	manager   *lifecycle.Manager
	id        string
	once      sync.Once
	closed    error
	stopped   atomic.Bool
	allow     rpc.Authorize
	delivery  sync.Mutex
	position  events.Position
	consumer  string
}

// Restore takes the directory lock for the lifetime of the instance. The
// caller supplies the last committed intent, a fresh trust policy and grants.
// A package change without a matching intent never resumes an old session.
// There is one attempt per explicit restore. The caller must not spin on error.
func Restore(ctx context.Context, dir string, trust map[string]manifest.Key, want Desired, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call) (*Instance, error) {
	return RestoreWithIsolation(ctx, dir, trust, want, policy, allow, call, moduleipc.Isolation{})
}

// RestoreWithIsolation binds launch requirements supplied by the trusted host.
// An unavailable required controller must fail before spawning the module.
func RestoreWithIsolation(ctx context.Context, dir string, trust map[string]manifest.Key, want Desired, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call, isolation moduleipc.Isolation) (*Instance, error) {
	instance, err := prepare(ctx, dir, trust, want, policy, allow, call, isolation)
	if err != nil {
		return nil, err
	}
	if err = instance.activate(ctx, want, call); err != nil {
		return nil, errors.Join(err, instance.Close())
	}
	return instance, nil
}

// prepare pins the signed image without running it. A supervisor must
// register this exact image before the first call into the child.
func prepare(ctx context.Context, dir string, trust map[string]manifest.Key, want Desired, policy lifecycle.Policy, allow rpc.Authorize, call lifecycle.Call, isolation moduleipc.Isolation) (*Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if call.ModuleID != "probe" {
		return nil, rpc.Incompatible
	}
	manager, err := lifecycle.New(want.Profile, policy, allow)
	if err != nil {
		return nil, err
	}
	s, err := moduleloader.Open(dir, call.ModuleID, trust)
	if err != nil {
		return nil, err
	}
	instance := &Instance{store: s, manager: manager, id: call.ModuleID, consumer: "module_" + call.ModuleID, allow: allow, position: events.Position{ProfileID: want.Profile}}
	success := false
	defer func() {
		if !success {
			instance.Close()
		}
	}()
	unit, err := s.Current()
	if err != nil {
		return nil, err
	}
	instance.installed = unit
	v := unit.Verified()
	raw, err := v.Manifest().Canonical()
	if err != nil || sha256.Sum256(raw) != want.ManifestSHA256 {
		return nil, rpc.Conflict
	}
	proc, err := moduleipc.NewWithIsolation(unit, policy.CallTimeout, isolation)
	if err != nil {
		return nil, err
	}
	instance.process = proc
	if err = manager.Install(v, proc); err != nil {
		return nil, err
	}
	if err = manager.Configure(call.ModuleID, want.Generation); err != nil {
		return nil, err
	}
	success = true
	return instance, nil
}

func (i *Instance) activate(ctx context.Context, want Desired, call lifecycle.Call) error {
	if want.Enabled {
		if err := i.manager.Enable(call.ModuleID); err != nil {
			return err
		}
		if err := i.manager.Start(ctx, call); err != nil {
			return err
		}
		if err := i.manager.Check(ctx, call); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (i *Instance) Status() lifecycle.Status {
	status, _ := i.manager.Status(i.id)
	if i.stopped.Load() {
		status.Health = lifecycle.Stopped
	}
	return status
}

// Check refreshes health using the current authorization policy.
func (i *Instance) Check(ctx context.Context, call lifecycle.Call) error {
	if i.stopped.Load() {
		return rpc.Unavailable
	}
	return i.manager.Check(ctx, call)
}

// Stop completes the normal shutdown handshake. Close must follow even on
// timeout or revocation; it reaps the child before releasing the slot lock.
func (i *Instance) Stop(ctx context.Context, call lifecycle.Call) error {
	return i.manager.Stop(ctx, call)
}
func (i *Instance) Close() error {
	i.once.Do(func() {
		if i.process != nil {
			i.closed = i.process.Close()
		}
		if i.installed != nil {
			i.closed = errors.Join(i.closed, i.installed.Close())
		}
		i.stopped.Store(true)
		i.closed = errors.Join(i.closed, i.store.Close())
	})
	return i.closed
}
