package main

import (
	"os"
	"path/filepath"
)

// Admission shared by route, WireGuard and Netplan changes. Each backend
// still owns its snapshots, confirmation semantics and independent rollback.
func requireNetworkIdle() error {
	if err := requireNoRelease(); err != nil {
		return err
	}
	if err := requireNoNetplanChange(); err != nil {
		return err
	}
	if err := requireNoWGJournal(); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(DataDir, routePendingFile)); err == nil {
		return errRoutePending
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Caller holds applyMu. Check pending journals only after acquiring the
// cross-process lease, never before restoring an interrupted transaction.
func beginNetworkChange() (func(), error) {
	unlock, err := lockRouteFiles()
	if err != nil {
		return nil, err
	}
	if err := requireNetworkIdle(); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}
