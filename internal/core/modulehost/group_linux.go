package modulehost

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
)

// Report contains only public state and a bounded failure classification.
// LastFailure survives a successful restart for diagnostic purposes.
type Report struct {
	ID string
	lifecycle.Status
	Starts      uint32
	LastFailure rpc.Code
}

type installation struct {
	identity     string
	id           string
	config       ServiceConfig
	dependencies []int
	want         Desired
	live         *Service

	// Published together under reportMu after a lifecycle transition.
	active    *Service
	replaced  chan struct{}
	following bool
}

// Group implements runtimehost.ProfileService. Calls are serialized, but
// Status remains readable while a module is in IPC or waiting for a retry.
// Any terminal error fails the group, the runtime then shuts down the fleet.
type Group struct {
	mu              sync.Mutex
	profile         string
	create          constructor
	slots           []installation
	started, closed bool
	reportMu        sync.Mutex
	reports         []Report
}

func (g *Group) RequiredProfile() string { return g.profile }

// Status returns independent snapshots in start order, including disabled slots.
func (g *Group) Status() []Report {
	g.reportMu.Lock()
	defer g.reportMu.Unlock()
	return slices.Clone(g.reports)
}

func (g *Group) set(index int, apply func(*Report)) {
	g.reportMu.Lock()
	defer g.reportMu.Unlock()
	apply(&g.reports[index])
}

func (g *Group) Start(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publishSessions()
	if g.closed || g.started || len(g.slots) == 0 {
		return rpc.Conflict
	}
	g.started = true
	for i, slot := range g.slots {
		if !slot.want.Enabled {
			// Enabled slots check the same pin under their runtime lock.
			// A disabled slot has no runtime, so recheck its intent here.
			st, err := LoadDesired(slot.config.Directory)
			if err != nil || st.Desired != slot.want {
				return errors.Join(fmt.Errorf("disabled %s: %w", slot.id, rpc.Conflict), err, g.stop(ctx, nil))
			}
			continue
		}
		if err := g.start(ctx, i); err != nil {
			return errors.Join(fmt.Errorf("start %s: %w", slot.id, err), g.stop(ctx, nil))
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, g.stop(ctx, nil))
	}
	return nil
}

// Start always re-opens the signed slot. Only failures with a durable
// retry reservation are retried. Never wait beyond the caller's deadline.
func (g *Group) start(ctx context.Context, i int) error {
	slot := &g.slots[i]
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		svc, err := g.create(slot.config)
		if err != nil {
			return err
		}
		svc.expected = &slot.want
		g.set(i, func(r *Report) { r.Health = lifecycle.Starting })
		if err = svc.Start(ctx); err == nil {
			svc.handle.instance.consumer = slot.consumerID()
			slot.live = svc
			status := svc.handle.Status()
			g.set(i, func(r *Report) {
				r.Status = status
				r.Starts++
			})
			return nil
		}
		if err = g.retry(ctx, i, errors.Join(err, svc.Close())); err != nil {
			return err
		}
	}
}

func transient(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range joined.Unwrap() {
			if !transient(e) {
				return false
			}
		}
		return len(joined.Unwrap()) > 0
	}
	return err == rpc.Unavailable || err == rpc.Timeout || err == ErrBackoff
}

func (g *Group) retry(ctx context.Context, i int, cause error) error {
	slot := &g.slots[i]
	st, err := LoadDesired(slot.config.Directory)
	var previous uint16
	g.set(i, func(r *Report) {
		previous = r.Failures
		r.Health = lifecycle.Degraded
		r.LastFailure = rpc.Unavailable
		var code rpc.Code
		if errors.As(cause, &code) {
			r.LastFailure = code
		}
		if errors.Is(cause, manifest.ErrUntrusted) {
			r.LastFailure = rpc.Denied
		}
		if err == nil && st.Desired == slot.want {
			r.Failures, r.RetryAfter, r.Exhausted = st.Failures, st.RetryAfter, st.Exhausted
		}
	})
	if err != nil {
		return errors.Join(cause, err)
	}
	if st.Desired != slot.want || st.Running {
		return errors.Join(cause, rpc.Conflict)
	}
	if st.Exhausted {
		return errors.Join(cause, ErrExhausted)
	}
	if !transient(cause) || st.RetryAfter.IsZero() {
		return cause
	}
	// A closed supervisor also reports Unavailable. Never recycle a stale
	// RetryAfter after a refusal that did not reserve a fresh attempt.
	if st.Failures <= previous && !errors.Is(cause, ErrBackoff) {
		return cause
	}
	if end, ok := ctx.Deadline(); ok && !st.RetryAfter.Before(end) {
		return errors.Join(cause, ErrBackoff)
	}
	timer := time.NewTimer(time.Until(st.RetryAfter))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errors.Join(cause, ctx.Err())
	case <-timer.C:
		return ctx.Err()
	}
}

// A failed provider invalidates its transitive consumers. Stop that
// subgraph before retrying, preserving all independent process sessions.
func (g *Group) Check(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publishSessions()
	if !g.started || g.closed {
		return rpc.Unavailable
	}
	for i := range g.slots {
		if err := ctx.Err(); err != nil {
			return err
		}
		slot := &g.slots[i]
		if !slot.want.Enabled {
			continue
		}
		if err := slot.live.Check(ctx); err != nil {
			failed := errors.Join(err, slot.live.Close())
			if slot.live.handle.revoked() {
				failed = errors.Join(failed, manifest.ErrUntrusted)
			}
			slot.live = nil
			affected := make([]bool, len(g.slots))
			affected[i] = true
			for j := i + 1; j < len(g.slots); j++ {
				for _, dep := range g.slots[j].dependencies {
					if affected[dep] {
						affected[j] = true
						break
					}
				}
			}
			if stopErr := g.stop(ctx, affected); stopErr != nil {
				failed = errors.Join(failed, stopErr)
			}
			if err := g.retry(ctx, i, failed); err != nil {
				return errors.Join(fmt.Errorf("health %s: %w", slot.id, err), g.stop(ctx, nil))
			}
			for j, selected := range affected {
				if selected && g.slots[j].want.Enabled {
					if err := g.start(ctx, j); err != nil {
						return errors.Join(fmt.Errorf("restart %s: %w", g.slots[j].id, err), g.stop(ctx, nil))
					}
				}
			}
		}
	}
	return ctx.Err()
}

func (g *Group) Stop(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publishSessions()
	return g.stop(ctx, nil)
}

func (g *Group) stop(ctx context.Context, selected []bool) error {
	if selected == nil {
		g.closed = true
	}
	var result error
	for i := len(g.slots) - 1; i >= 0; i-- {
		slot := &g.slots[i]
		if slot.live == nil || selected != nil && !selected[i] {
			continue
		}
		g.set(i, func(r *Report) { r.Health = lifecycle.Stopping })
		err := errors.Join(slot.live.Stop(ctx), slot.live.Close())
		slot.live = nil
		g.set(i, func(r *Report) {
			r.Health = lifecycle.Stopped
			if err != nil {
				r.LastFailure = rpc.Unavailable
			}
		})
		if err != nil {
			result = errors.Join(result, fmt.Errorf("stop %s: %w", slot.id, err))
		}
	}
	return result
}

// Close reaps remaining children even if Stop was never called. The
// underlying durable slot accounts for an unacknowledged shutdown.
func (g *Group) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publishSessions()
	g.closed = true
	var result error
	for i := len(g.slots) - 1; i >= 0; i-- {
		if s := g.slots[i].live; s != nil {
			result = errors.Join(result, s.Close())
			g.slots[i].live = nil
			g.set(i, func(r *Report) { r.Health = lifecycle.Stopped })
		}
	}
	return result
}
