//go:build !linux

package main

import (
	"context"
	"vpnguard/internal/safecopy"
)

func captureSettings(context.Context, string) (safecopy.Snapshot, error) {
	return safecopy.Snapshot{}, errNoSim
}
