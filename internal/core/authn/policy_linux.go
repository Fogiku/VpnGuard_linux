// Package authn binds trusted Linux server-side connections to local policy.
// It opens no listener and receives no authentication fields over the wire.
package authn

import (
	"errors"
	"slices"
	"sync/atomic"

	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/pilot"
)

var (
	ErrPolicy = errors.New("invalid local authorization policy")
	ErrDenied = errors.New("local session denied")
)

type Kind string

const (
	User    Kind = "user"
	Service Kind = "service"
	Module  Kind = "module"
)

// Account requires a dedicated local UID with the specified effective GID.
// Name is a stable identifier and must not be reassigned to another actor.
type Account struct {
	UID, GID uint32
	Kind     Kind
	Name     string
	Profiles map[string]Role
}

// Role is assigned per profile. Events and Snapshots refer to raw store
// deliveries. RPC permissions for limited projections are independent.
type Role struct {
	Rights            pilot.Rights
	Events, Snapshots bool
	RPC               map[string][]rpc.Method
}

type policy struct {
	revision uint64
	byUID    map[uint32]Account
}

type Authority struct{ current atomic.Pointer[policy] }

func New(accounts []Account) (*Authority, error) {
	a := new(Authority)
	if err := a.Replace(accounts); err != nil {
		return nil, err
	}
	return a, nil
}

func (a Account) actor() string { return string(a.Kind) + "_" + a.Name }

func (a Account) validateRole(role Role) bool {
	const known = pilot.ViewProfile | pilot.ReadHistory | pilot.ApplyPolicy | pilot.ReviewRecovery
	if a.Kind != User && role.Rights&pilot.ReviewRecovery != 0 {
		return false
	}
	if role.Rights&^known != 0 || role.Snapshots && (!role.Events || role.Rights&pilot.ViewProfile == 0) {
		return false
	}
	if a.Kind == Module && (role.Rights != 0 || role.Events || role.Snapshots) {
		return false
	}
	for module, methods := range role.RPC {
		if !rpc.ValidID(module) || a.Kind == Module && module != a.Name {
			return false
		}
		for i, method := range methods {
			if slices.Contains(methods[:i], method) {
				return false
			}
			switch method {
			case rpc.Start, rpc.Health, rpc.Stop:
				if a.Kind == Module {
					return false
				}
			case rpc.PolicyEvent, rpc.PolicySnapshot:
				// Only the limited projection. The module host must also
				// check the installed manifest and the active instance.
			default:
				return false
			}
		}
	}
	return true
}

// Replace atomically revokes every existing session, including on regrant.
// Invalid input leaves the last policy intact. An empty list denies all.
func (a *Authority) Replace(accounts []Account) error {
	index, err := validateAccounts(accounts)
	if err != nil {
		return err
	}
	for {
		previous := a.current.Load()
		revision := uint64(1)
		if previous != nil {
			revision = previous.revision + 1
			if revision == 0 {
				return ErrPolicy
			}
		}
		if a.current.CompareAndSwap(previous, &policy{revision: revision, byUID: index}) {
			return nil
		}
	}
}

func validateAccounts(accounts []Account) (map[uint32]Account, error) {
	index := make(map[uint32]Account, len(accounts))
	actors := make(map[string]bool, len(accounts))
	for _, account := range accounts {
		_, duplicate := index[account.UID]
		if duplicate || actors[account.actor()] || !rpc.ValidID(account.Name) || !rpc.ValidID(account.actor()) ||
			(account.Kind != User && account.Kind != Service && account.Kind != Module) ||
			account.UID == ^uint32(0) || account.GID == ^uint32(0) || len(account.Profiles) > pilot.MaxProfiles {
			return nil, ErrPolicy
		}
		actors[account.actor()] = true
		profiles := make(map[string]Role, len(account.Profiles))
		for profile, role := range account.Profiles {
			if !rpc.ValidID(profile) || !account.validateRole(role) {
				return nil, ErrPolicy
			}
			grants := make(map[string][]rpc.Method, len(role.RPC))
			for module, methods := range role.RPC {
				grants[module] = slices.Clone(methods)
			}
			role.RPC = grants
			profiles[profile] = role
		}
		account.Profiles = profiles
		index[account.UID] = account
	}
	return index, nil
}
