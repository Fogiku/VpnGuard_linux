// Package runtimehost runs a single isolated probe-pool profile on Linux.
// The database and the simulated executor use independent directories.
package runtimehost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/store"
)

const timeout = 5 * time.Second

func layout(root string) (pilot.Options, simulator.Pool) {
	return pilot.Options{
		Directory: filepath.Join(root, "store"), Scope: "home", Epoch: 1,
		Baseline: config.Settings{Schema: 1, Parallel: 2, TimeoutMS: 60},
		Queue:    1, Timeout: timeout,
	}, simulator.Pool{Directory: filepath.Join(root, "simulator")}
}

// The operator supplies a stable, trusted parent. Refuse aliases and never
// create missing ancestors or use the working directory as a default.
func checkRoot(root string) error {
	if !filepath.IsAbs(root) || root == "/" || filepath.Clean(root) != root {
		return store.ErrIntegrity
	}
	parent := filepath.Dir(root)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return err
	}
	if resolved != parent {
		return store.ErrIntegrity
	}
	return nil
}

// Init only provisions a new directory. Publish the active SQLite slot last.
// A partial installation is preserved for inspection, never repaired by Run.
func Init(ctx context.Context, root string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkRoot(root); err != nil {
		return err
	}
	opts, pool := layout(root)
	for _, dir := range []string{root, opts.Directory, pool.Directory} {
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	db, err := store.Create(ctx, filepath.Join(opts.Directory, string(store.Original)))
	if err != nil {
		return err
	}
	if err = errors.Join(db.InitScope(ctx, opts.Scope, profile.Normalized(opts.Scope, opts.Baseline)), db.Close()); err != nil {
		return err
	}
	if err = pool.Init(ctx, opts.Scope, opts.Epoch, opts.Baseline); err != nil {
		return err
	}
	return store.Select(ctx, opts.Directory, "", store.Original)
}

func private(path string, directory bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st := fi.Sys().(*syscall.Stat_t)
	if int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0077 != 0 ||
		directory && !fi.IsDir() || !directory && (!fi.Mode().IsRegular() || st.Nlink != 1) {
		return store.ErrIntegrity
	}
	return nil
}

// SQLite can leave sidecars with the creator's umask after a crash. For
// older owners in a private directory, narrow permissions on the verified
// descriptor only. Never follow or chmod an alias, or repair a writable
// file accessible to others.
func checkSidecar(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 == 0 {
		return private(path, false)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	st := fi.Sys().(*syscall.Stat_t)
	if !os.SameFile(info, fi) || int(st.Uid) != os.Geteuid() || st.Nlink != 1 || fi.Mode()&^0044 != 0600 {
		return store.ErrIntegrity
	}
	return f.Chmod(0600)
}

func checkLayout(root string, opts pilot.Options, pool simulator.Pool) error {
	if err := checkRoot(root); err != nil {
		return err
	}
	for _, dir := range []string{root, opts.Directory, pool.Directory} {
		if err := private(dir, true); err != nil {
			return err
		}
	}
	for _, path := range []string{filepath.Join(opts.Directory, "active"), filepath.Join(pool.Directory, "pool.json")} {
		if err := private(path, false); err != nil {
			return err
		}
	}
	// Check SQLite sidecars too. WithActive selects and validates the actual
	// slot under its directory lock, including after an interrupted write.
	for _, slot := range []store.Slot{store.Original, store.Restored} {
		db := filepath.Join(opts.Directory, string(slot))
		if err := private(db, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			err := checkSidecar(db + suffix)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
