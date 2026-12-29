// Command vpnguard-updater selects slots in an offline pilot installation.
// Stop all writers first. POLICY is a private canonical JSON encoding of
// update.Installer, provisioned and rollback-protected by the host. A release
// directory contains manifest.json, signature, core, sbom and provenance.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vpnguard/internal/core/update"
	"vpnguard/internal/core/updatesupervisor"
)

func run(ctx context.Context, args []string) (update.Slot, error) {
	if !(len(args) == 2 && (args[0] == "recover" || args[0] == "init-floor") || len(args) == 3 && (args[0] == "apply" || args[0] == "apply-reviewed")) {
		return update.Slot{}, errors.New("usage: vpnguard-updater init-floor POLICY | recover POLICY | apply POLICY RELEASE_DIR | apply-reviewed POLICY RELEASE_DIR")
	}
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return update.Slot{}, os.ErrPermission
	}
	i, err := update.LoadInstaller(args[1])
	if err != nil {
		return update.Slot{}, err
	}
	if args[0] == "init-floor" {
		return update.Slot{}, i.InitializeAttemptFloor(ctx)
	}
	if args[0] == "recover" {
		return updatesupervisor.Recover(ctx, i, 30*time.Second)
	}
	if args[0] == "apply-reviewed" && i.Trust.Review == nil {
		return update.Slot{}, update.ErrRelease
	}
	b, err := i.Trust.LoadRelease(args[2])
	if err != nil {
		return update.Slot{}, err
	}
	return updatesupervisor.Apply(ctx, i, b, 30*time.Second)
}

func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	slot, err := run(ctx, os.Args[1:])
	cancel()
	stop()
	if slot.Directory != "" {
		// Even a successful fallback is a failed update. Emit its selection
		// for diagnostics and return nonzero so it cannot be called success.
		err = errors.Join(err, json.NewEncoder(os.Stdout).Encode(slot))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
