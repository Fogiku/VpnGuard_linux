//go:build corepilot

package main

import (
	"context"
	"encoding/json"
	"os"
	"strconv"

	"vpnguard/internal/core/runtimehost"
)

const pilotUsage = " | --pilot-check-profiles | --pilot-check-routes | --pilot-check-copy FILE | --pilot-init DIR | --pilot DIR | --pilot-set DIR BASE PARALLEL TIMEOUT_MS TOKEN | --pilot-fleet-init DIR PROFILE... | --pilot-fleet DIR | --pilot-fleet-monitor DIR | --pilot-module-live DIR | --pilot-module-catalog DIR | --pilot-fleet-modules DIR | --pilot-fleet-set DIR PROFILE BASE PARALLEL TIMEOUT_MS TOKEN"

func parsePilot(args []string) func(context.Context) error {
	if len(args) == 1 && args[0] == "--pilot-check-routes" {
		return func(ctx context.Context) error { return checkRoutes(ctx, os.Stdin, os.Stdout) }
	}
	if len(args) == 1 && args[0] == "--pilot-check-profiles" {
		return func(ctx context.Context) error { return checkProfiles(ctx, os.Stdin, os.Stdout) }
	}
	if len(args) >= 3 && args[0] == "--pilot-fleet-init" {
		return func(ctx context.Context) error { return runtimehost.InitFleet(ctx, args[1], args[2:]) }
	}
	if len(args) == 2 {
		switch args[0] {
		case "--pilot-check-copy":
			return func(ctx context.Context) error { return checkCopy(ctx, args[1], os.Stdout) }
		case "--pilot-init":
			return func(ctx context.Context) error { return runtimehost.Init(ctx, args[1]) }
		case "--pilot-module-live":
			return func(ctx context.Context) error {
				return runtimehost.LiveModuleCatalog(ctx, args[1], os.Stdin, json.NewEncoder(os.Stdout).Encode)
			}
		case "--pilot-module-catalog":
			return func(ctx context.Context) error {
				done := context.AfterFunc(ctx, func() { os.Stdin.Close() })
				defer done()
				return runtimehost.ModuleCatalog(ctx, args[1], os.Stdin, json.NewEncoder(os.Stdout).Encode)
			}
		case "--pilot-fleet-modules":
			return func(ctx context.Context) error {
				done := context.AfterFunc(ctx, func() { os.Stdin.Close() })
				defer done()
				return runtimehost.RunModulePilot(ctx, args[1], os.Stdin, json.NewEncoder(os.Stdout).Encode)
			}
		case "--pilot-fleet-monitor":
			return func(ctx context.Context) error {
				enc := json.NewEncoder(os.Stdout)
				return runtimehost.MonitorFleet(ctx, args[1], enc.Encode)
			}
		case "--pilot-fleet":
			return func(ctx context.Context) error {
				out := json.NewEncoder(os.Stdout)
				return runtimehost.RunFleet(ctx, args[1], nil, func(e runtimehost.FleetEvent) error { return out.Encode(e) })
			}
		case "--pilot":
			return func(ctx context.Context) error {
				out := json.NewEncoder(os.Stdout)
				return runtimehost.Run(ctx, args[1], nil, func(e runtimehost.Event) error { return out.Encode(e) })
			}
		}
	}
	fleet := len(args) == 7 && args[0] == "--pilot-fleet-set"
	if !fleet && (len(args) != 6 || args[0] != "--pilot-set") {
		return nil
	}
	numbers := args[len(args)-4:]
	base, err := strconv.ParseUint(numbers[0], 10, 53)
	if err != nil {
		return nil
	}
	parallel, err := strconv.ParseUint(numbers[1], 10, 16)
	if err != nil {
		return nil
	}
	timeoutMS, err := strconv.ParseUint(numbers[2], 10, 32)
	if err != nil {
		return nil
	}
	return func(ctx context.Context) error {
		if fleet {
			return runtimehost.SetProfile(ctx, args[1], args[2], base, uint16(parallel), uint32(timeoutMS), numbers[3])
		}
		return runtimehost.Set(ctx, args[1], base, uint16(parallel), uint32(timeoutMS), numbers[3])
	}
}
