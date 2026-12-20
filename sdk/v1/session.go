// Package v1 provides the module side of the typed v1 lifecycle contract.
package v1

import (
	"context"
	"sync"

	"vpnguard/contracts/rpc"
)

const Version = 1

// Session records the current profile and configuration generation. A module
// with its own workers calls Start after successful initialization, Health
// after checking its workers, and Stop after draining them. Authentication
// and permission checks remain the caller's responsibility.
type Session struct {
	mu         sync.Mutex
	moduleID   string
	profileID  string
	generation uint64
}

var _ rpc.Module = (*Session)(nil)

func NewSession(moduleID string) *Session {
	return &Session{moduleID: moduleID}
}

func (s *Session) check(ctx context.Context, r rpc.Request) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.ModuleID != s.moduleID || (s.profileID != "" && r.ProfileID != s.profileID) {
		return rpc.Denied
	}
	if s.generation != 0 && r.Generation != s.generation {
		return rpc.Conflict
	}
	return ctx.Err()
}

func (s *Session) Start(ctx context.Context, r rpc.Request) (rpc.Ready, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx, r); err != nil {
		return rpc.Ready{}, err
	}
	s.profileID, s.generation = r.ProfileID, r.Generation
	return rpc.Ready{Generation: s.generation}, nil
}

func (s *Session) Health(ctx context.Context, r rpc.Request) (rpc.Ready, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx, r); err != nil {
		return rpc.Ready{}, err
	}
	if s.generation == 0 {
		return rpc.Ready{}, rpc.Unavailable
	}
	return rpc.Ready{Generation: s.generation}, nil
}

func (s *Session) Stop(ctx context.Context, r rpc.Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx, r); err != nil {
		return err
	}
	s.profileID, s.generation = "", 0
	return nil
}
