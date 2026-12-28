package runtimehost

import (
	"context"
	"os"
	"slices"

	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
)

// Keep deletion intents in the same commit as removal. Only the fleet
// holding the database lease can drain them. A lost ACK is safe to retry.
const maxRetired = 8 * modulehost.MaxRegistrations

type retiredCursor struct{ Profile, ID, Installation string }

func (m member) cursor() retiredCursor { return retiredCursor{m.Profile, m.ID, m.Installation} }

func (c moduleCatalog) validRetired() bool {
	if len(c.Retired) > maxRetired {
		return false
	}
	seen := make(map[retiredCursor]bool)
	for _, m := range c.Members {
		seen[m.cursor()] = true
	}
	for _, r := range c.Retired {
		if !rpc.ValidID(r.Profile) || !rpc.ValidID(r.ID) || !rpc.ValidID(r.Installation) || seen[r] {
			return false
		}
		seen[r] = true
	}
	return true
}

func (c *moduleCatalog) drain(ctx context.Context, dir *os.File, profiles []string, owners []*pilot.Owner) error {
	if len(c.Retired) == 0 {
		return nil
	}
	if !c.validRetired() || len(profiles) != len(owners) {
		return operation.ErrInvalid
	}
	for _, r := range c.Retired {
		i, ok := slices.BinarySearch(profiles, r.Profile)
		if !ok {
			return operation.ErrInvalid
		}
		if err := owners[i].RetireModuleCursor(ctx, r.Profile, modulehost.ModuleConsumer(r.Installation, r.ID)); err != nil {
			return err
		}
	}
	c.Retired = nil
	return publishCatalog(dir, *c)
}
