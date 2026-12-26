// Package runtimehost runs isolated probe-pool profiles on Linux.
// The database and the simulated executor use independent directories.
package runtimehost

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/operation"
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
	return provision(ctx, root, []string{"home"}, false)
}

// InitFleet provisions a dedicated store with one simulator per scope.
// It deliberately uses a different layout from the original pilot so
// that an older binary cannot run a fleet directory as a single profile.
func InitFleet(ctx context.Context, root string, profiles []string) error {
	return provision(ctx, root, profiles, true)
}

func checkedProfiles(names []string) ([]string, error) {
	if len(names) == 0 || len(names) > pilot.MaxProfiles {
		return nil, operation.ErrInvalid
	}
	names = slices.Clone(names)
	slices.Sort(names)
	opts, _ := layout("")
	for i, name := range names {
		// The v1 schema only accepts single-component ASCII identifiers.
		if _, err := config.New(name, config.Revision{Settings: opts.Baseline}); err != nil {
			return nil, err
		}
		if i > 0 && names[i-1] == name {
			return nil, operation.ErrConflict
		}
	}
	return names, nil
}

func profileLayout(root, name string, fleet bool) (pilot.Options, simulator.Pool) {
	opts, pool := layout(root)
	if fleet {
		opts.Scope = name
		pool.Directory = filepath.Join(root, "profiles", name)
	}
	return opts, pool
}

func provision(ctx context.Context, root string, names []string, fleet bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkRoot(root); err != nil {
		return err
	}
	names, err := checkedProfiles(names)
	if err != nil {
		return err
	}
	opts, _ := layout(root)
	dirs := []string{root, opts.Directory}
	if fleet {
		dirs = append(dirs, filepath.Join(root, "profiles"))
	}
	for _, dir := range dirs {
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	db, err := store.Create(ctx, filepath.Join(opts.Directory, string(store.Original)))
	if err != nil {
		return err
	}
	for _, name := range names {
		o, pool := profileLayout(root, name, fleet)
		if err = os.Mkdir(pool.Directory, 0700); err != nil {
			break
		}
		if err = db.InitScope(ctx, name, profile.Normalized(name, o.Baseline)); err != nil {
			break
		}
		if err = pool.Init(ctx, name, o.Epoch, o.Baseline); err != nil {
			break
		}
	}
	if err = errors.Join(err, db.Close()); err != nil {
		return err
	}
	// The active slot is the last publication. Persist directory entries
	// for every independent simulator before allowing any worker to run.
	for _, dir := range []string{dirs[len(dirs)-1], root} {
		f, err := os.Open(dir)
		if err != nil {
			return err
		}
		if err = errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return store.Select(ctx, opts.Directory, "", store.Original)
}

func profileNames(root string, fleet bool) ([]string, error) {
	if err := checkRoot(root); err != nil {
		return nil, err
	}
	if err := private(root, true); err != nil {
		return nil, err
	}
	profiles := filepath.Join(root, "profiles")
	other := profiles
	if fleet {
		other = filepath.Join(root, "simulator")
	}
	if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
		return nil, store.ErrIntegrity
	}
	if !fleet {
		return []string{"home"}, nil
	}
	if err := private(profiles, true); err != nil {
		return nil, err
	}
	d, err := os.Open(profiles)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(pilot.MaxProfiles + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return checkedProfiles(names)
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
	if err := checkPool(pool); err != nil {
		return err
	}
	return checkDatabase(root, opts.Directory)
}

func checkPool(pool simulator.Pool) error {
	if err := private(pool.Directory, true); err != nil {
		return err
	}
	return private(filepath.Join(pool.Directory, "pool.json"), false)
}

func checkDatabase(root, directory string) error {
	for _, dir := range []string{root, directory} {
		if err := private(dir, true); err != nil {
			return err
		}
	}
	if err := private(filepath.Join(directory, "active"), false); err != nil {
		return err
	}
	// Check SQLite sidecars too. WithActive selects and validates the actual
	// slot under its directory lock, including after an interrupted write.
	for _, slot := range []store.Slot{store.Original, store.Restored} {
		db := filepath.Join(directory, string(slot))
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
