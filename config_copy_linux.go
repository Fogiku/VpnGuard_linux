package main

import (
	"context"
	"syscall"
	"vpnguard/internal/safecopy"
)

func captureSettings(ctx context.Context, root string) (safecopy.Snapshot, error) {
	if !applyMu.TryLock() {
		return safecopy.Snapshot{}, safecopy.ErrBusy
	}
	defer applyMu.Unlock()
	for _, lock := range []string{"routes.lock", "config.lock"} {
		release, err := lockGatewayFileWithFlags(lock, syscall.LOCK_EX|syscall.LOCK_NB)
		if err != nil {
			return safecopy.Snapshot{}, safecopy.ErrBusy
		}
		defer release()
	}
	return safecopy.Capture(ctx, DataDir, root, Version)
}
