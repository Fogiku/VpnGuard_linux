//go:build corepilot

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/runtimehost"
)

var errProfileCopy = errors.New("profile inventory rehearsal failed")

// The offline migration tool sends only a bounded array of profile IDs on
// stdin. Do not expose names on the command line or return store paths.
// Initialize once and verify two independent opens of the same fleet.
func checkProfiles(ctx context.Context, in io.Reader, out io.Writer) error {
	const limit = 8192
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	var names []string
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &names) != nil || len(names) == 0 || len(names) > 64 {
		return errProfileCopy
	}
	slices.Sort(names)
	work, err := os.MkdirTemp("", "vpnguard-inventory-")
	if err != nil {
		return errProfileCopy
	}
	run := func() error {
		ctx, stop := context.WithTimeout(ctx, 45*time.Second)
		defer stop()
		root := filepath.Join(work, "fleet")
		if err := runtimehost.InitFleet(ctx, root, names); err != nil {
			return err
		}
		for range 2 {
			run, cancel := context.WithCancel(ctx)
			phase := kernel.Ready
			err := runtimehost.RunFleet(run, root, nil, func(e runtimehost.FleetEvent) error {
				if e.State != phase || len(e.Profiles) != len(names) {
					return errProfileCopy
				}
				for i, p := range e.Profiles {
					if p.Scope != names[i] || p.Revision != 0 || p.Generation != 1 {
						return errProfileCopy
					}
				}
				if phase == kernel.Ready {
					phase = kernel.Stopped
					cancel()
				} else {
					phase = ""
				}
				return nil
			})
			cancel()
			if err != nil || phase != "" {
				return errProfileCopy
			}
		}
		return ctx.Err()
	}
	// Report success only after removing the temporary state.
	err = run()
	if cleanup := os.RemoveAll(work); err != nil || cleanup != nil {
		return errProfileCopy
	}
	_, err = fmt.Fprintf(out, "vpnguard.profile-copy.v1 %d %x\n", len(names), sha256.Sum256(raw))
	return err
}
