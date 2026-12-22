// Package services orders and supervises a bounded set of in-process services.
// It has no knowledge of the gateway or of the implementations it runs.
package services

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	MaxServices     = 256
	MaxDependencies = 32
)

type Dependency struct {
	ID      string
	Version uint32 // exact service contract version
}

// Start returns only once ready. On failure it releases any partial resources.
// A successful service owns its lifetime until Stop, not until the startup
// context expires. Both hooks must cooperate with cancellation.
type Service struct {
	ID          string
	Version     uint32
	Optional    bool
	Requires    []Dependency
	Start, Stop func(context.Context) error
}

type Failure struct {
	ID  string
	Err error
}

type Plan struct{ order []Service }

func validID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// Compile validates all declared edges before invoking any service. Optional
// affects runtime failures only. Configuration errors always reject the graph.
func Compile(input []Service) (*Plan, error) {
	if len(input) == 0 || len(input) > MaxServices {
		return nil, errors.New("invalid service count")
	}
	nodes := make(map[string]Service, len(input))
	ids := make([]string, 0, len(input))
	for _, s := range input {
		if !validID(s.ID) || s.Version == 0 || s.Start == nil || s.Stop == nil || len(s.Requires) > MaxDependencies {
			return nil, errors.New("invalid service definition")
		}
		if _, ok := nodes[s.ID]; ok {
			return nil, fmt.Errorf("duplicate service %s", s.ID)
		}
		s.Requires = slices.Clone(s.Requires)
		for _, dep := range s.Requires {
			if !validID(dep.ID) || dep.Version == 0 {
				return nil, fmt.Errorf("%s: invalid dependency", s.ID)
			}
		}
		slices.SortFunc(s.Requires, func(a, b Dependency) int { return cmp.Compare(a.ID, b.ID) })
		nodes[s.ID] = s
		ids = append(ids, s.ID)
	}
	slices.Sort(ids)
	plan := new(Plan)
	visiting := make(map[string]bool, len(input))
	var visit func(string) error
	visit = func(id string) error {
		if active, ok := visiting[id]; ok {
			if active {
				return fmt.Errorf("dependency cycle at %s", id)
			}
			return nil
		}
		visiting[id] = true
		s := nodes[id]
		for i, dep := range s.Requires {
			if i > 0 && dep.ID == s.Requires[i-1].ID {
				return fmt.Errorf("%s: repeated dependency %s", id, dep.ID)
			}
			target, ok := nodes[dep.ID]
			if !ok {
				return fmt.Errorf("%s: missing dependency %s", id, dep.ID)
			}
			if target.Version != dep.Version {
				return fmt.Errorf("%s: incompatible version of %s", id, dep.ID)
			}
			if err := visit(dep.ID); err != nil {
				return err
			}
		}
		visiting[id] = false
		plan.order = append(plan.order, s)
		return nil
	}
	for _, id := range ids {
		if err := visit(id); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

// Run executes one lifecycle. The caller serializes runs for the same services.
// Startup (including ready) and shutdown each have a shared timeout. The
// runner starts no background goroutines and never retries a failed hook.
func (p *Plan) Run(ctx context.Context, startup, shutdown time.Duration, ready func(context.Context, []Failure) error) (err error) {
	if p == nil || len(p.order) == 0 || startup <= 0 || shutdown <= 0 || ready == nil {
		return errors.New("invalid lifecycle parameters")
	}
	started := make([]Service, 0, len(p.order))
	defer func() {
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdown)
		defer cancel()
		for i := len(started) - 1; i >= 0; i-- {
			if stop.Err() != nil {
				break
			}
			s := started[i]
			if e := s.Stop(stop); e != nil {
				err = errors.Join(err, fmt.Errorf("stop %s: %w", s.ID, e))
			}
		}
		if stop.Err() != nil {
			err = errors.Join(err, fmt.Errorf("shutdown incomplete: %w", stop.Err()))
		}
	}()
	boot, cancel := context.WithTimeout(ctx, startup)
	defer cancel()
	unavailable := make(map[string]bool)
	var failures []Failure
	for i, s := range p.order {
		if e := boot.Err(); e != nil {
			return e
		}
		var cause error
		for _, dep := range s.Requires {
			if unavailable[dep.ID] {
				cause = fmt.Errorf("dependency %s unavailable", dep.ID)
				break
			}
		}
		if cause == nil {
			if s.Optional {
				// Reserve time for subsequent services and the readiness hook.
				deadline, _ := boot.Deadline()
				share := time.Until(deadline) / time.Duration(len(p.order)-i+1)
				step, done := context.WithTimeout(boot, share)
				cause = s.Start(step)
				done()
			} else {
				cause = s.Start(boot)
			}
		}
		if cause == nil {
			started = append(started, s)
		} else if !s.Optional {
			return fmt.Errorf("start %s: %w", s.ID, cause)
		} else {
			failures = append(failures, Failure{s.ID, cause})
			unavailable[s.ID] = true
		}
	}
	if e := boot.Err(); e != nil {
		return e
	}
	if e := ready(boot, failures); e != nil {
		return e
	}
	if errors.Is(boot.Err(), context.DeadlineExceeded) {
		return boot.Err()
	}
	cancel()
	<-ctx.Done()
	return nil
}
