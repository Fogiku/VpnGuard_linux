//go:build corepilot

package main

import (
	"context"
	"encoding/json"
	"os"
	"strconv"

	"vpnguard/internal/core/runtimehost"
)

const pilotUsage = " | --pilot-init DIR | --pilot DIR | --pilot-set DIR BASE PARALLEL TIMEOUT_MS TOKEN"

func parsePilot(args []string) func(context.Context) error {
	if len(args) == 2 {
		switch args[0] {
		case "--pilot-init":
			return func(ctx context.Context) error { return runtimehost.Init(ctx, args[1]) }
		case "--pilot":
			return func(ctx context.Context) error {
				out := json.NewEncoder(os.Stdout)
				return runtimehost.Run(ctx, args[1], nil, func(e runtimehost.Event) error { return out.Encode(e) })
			}
		}
	}
	if len(args) != 6 || args[0] != "--pilot-set" {
		return nil
	}
	base, err := strconv.ParseUint(args[2], 10, 53)
	if err != nil {
		return nil
	}
	parallel, err := strconv.ParseUint(args[3], 10, 16)
	if err != nil {
		return nil
	}
	timeoutMS, err := strconv.ParseUint(args[4], 10, 32)
	if err != nil {
		return nil
	}
	return func(ctx context.Context) error {
		return runtimehost.Set(ctx, args[1], base, uint16(parallel), uint32(timeoutMS), args[5])
	}
}
