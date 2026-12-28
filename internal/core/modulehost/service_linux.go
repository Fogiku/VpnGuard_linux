package modulehost

import (
	"context"
	"errors"
	"sync"

	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/moduleipc"
)

// ServiceConfig is provided by the trusted host, never by an installed
// package. The caller owns the shared supervisor and cgroup descriptor.
type ServiceConfig struct {
	Supervisor         *TrustSupervisor
	Directory, Profile string
	Policy             lifecycle.Policy
	Allow              rpc.Authorize
	Call               lifecycle.Call
	Isolation          moduleipc.Isolation
	Credential         Credential
}

// Service adapts one required, enabled probe to the host lifecycle.
// A new instance is needed for every boot. Close always reaps the child.
type Service struct {
	mu              sync.Mutex
	config          ServiceConfig
	expected        *Desired
	handle          *Managed
	started, closed bool
	streamFailure   rpc.Code
}

// NewService requires the full isolation policy. It never retries with
// fewer restrictions on a machine missing a prerequisite.
func NewService(c ServiceConfig) (*Service, error) {
	i := c.Isolation
	if !moduleipc.ValidPermanentAccount(i.PermanentName, i.FilesystemUID, i.FilesystemGID) ||
		!i.RequireFilesystem || !i.RequireNamespaces || !i.RequireCgroup || i.Cgroup == nil || i.MaxTasks == 0 {
		return nil, rpc.Denied
	}
	return NewPilotService(c)
}

// NewPilotService permits reduced isolation for the local signed fixture.
// Even a pilot must honor the account and isolation pinned by Resume.
func NewPilotService(c ServiceConfig) (*Service, error) {
	if c.Supervisor == nil || c.Call.ModuleID != "probe" || c.Allow == nil || !rpc.ValidID(c.Profile) {
		return nil, rpc.Validation
	}
	return &Service{config: c}, nil
}

// RequiredProfile binds the provisioned module to a profile owned by the
// runtime. The host checks membership before starting any dependencies.
func (s *Service) RequiredProfile() string { return s.config.Profile }

func (s *Service) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.started {
		return rpc.Conflict
	}
	s.started = true
	c := s.config
	if err := c.Credential.check(c.Directory, c.Profile); err != nil {
		return err
	}
	// Recheck after the external authorization callback, which may race
	// with revocation while the package or health response is in flight.
	allow := func(method rpc.Method, profile, id string) bool {
		return c.Allow(method, profile, id) && c.Credential.check(c.Directory, c.Profile) == nil
	}
	m, err := c.Supervisor.resumeExpected(ctx, c.Directory, c.Profile, c.Policy, allow, c.Call, c.Isolation, s.expected)
	if err != nil {
		return err
	}
	s.handle = m
	if m.Status().Health != lifecycle.Ready {
		return errors.Join(rpc.Unavailable, m.Close())
	}
	return s.authorized()
}

func (s *Service) authorized() error {
	if s.closed || s.handle == nil {
		return rpc.Unavailable
	}
	c := s.config
	if c.Credential.check(c.Directory, c.Profile) != nil || c.Isolation.CheckFilesystem() != nil {
		// A revoked local identity cannot authorize another IPC exchange.
		return errors.Join(rpc.Denied, s.handle.Close())
	}
	return nil
}

func (s *Service) Check(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.authorized(); err != nil {
		return err
	}
	// A transport failure may have discarded the child. Even if a
	// later health reply succeeds, the lost delivery requires recovery.
	if s.streamFailure != "" {
		return errors.Join(s.streamFailure, s.handle.Close())
	}
	if err := s.handle.Check(ctx, s.config.Call); err != nil {
		return errors.Join(err, s.handle.Close())
	}
	return s.authorized()
}

func (s *Service) Stop(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.authorized(); err != nil {
		return err
	}
	if err := s.handle.Stop(ctx, s.config.Call); err != nil {
		return errors.Join(err, s.handle.Close())
	}
	return nil
}

func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.handle != nil {
		return s.handle.Close()
	}
	return nil
}
