package safecopy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/internal/storage"
)

func readGroup(ctx context.Context, dir, group string, files map[string][]byte, remaining *int) error {
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if errors.Is(err, unix.ENOENT) && group != "data" {
		return nil
	}
	if err != nil {
		return ErrSource
	}
	d := os.NewFile(uintptr(fd), dir)
	defer d.Close()
	names, err := d.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 4096 {
		return ErrSource
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if group == "data" && strings.HasSuffix(name, "-pending.json") {
			return ErrBusy
		}
		key := group + "/" + name
		if !allowed(key) {
			continue
		}
		if len(files) >= maxFiles {
			return ErrSource
		}
		f, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return ErrSource
		}
		file := os.NewFile(uintptr(f), name)
		var st unix.Stat_t
		if unix.Fstat(f, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size > int64(*remaining) {
			file.Close()
			return ErrSource
		}
		b, err := io.ReadAll(io.LimitReader(file, int64(*remaining)+1))
		file.Close()
		if err != nil || len(b) > *remaining || int64(len(b)) != st.Size {
			return ErrSource
		}
		*remaining -= len(b)
		files[key] = b
	}
	return nil
}

// Capture runs under the caller's gateway leases. Compare two complete reads
// because some external configuration files also have independent writers.
func Capture(ctx context.Context, dataDir, systemRoot, version string) (Snapshot, error) {
	read := func() (map[string][]byte, error) {
		files := map[string][]byte{}
		remaining := maxBytes
		for group := range groups {
			dir := filepath.Join(systemRoot, group)
			if group == "data" {
				dir = dataDir
			}
			if err := readGroup(ctx, dir, group, files, &remaining); err != nil {
				return nil, err
			}
		}
		return files, nil
	}
	first, err := read()
	if err != nil {
		return Snapshot{}, err
	}
	second, err := read()
	if err != nil {
		return Snapshot{}, err
	}
	if len(first) != len(second) {
		return Snapshot{}, ErrBusy
	}
	for name, b := range first {
		if other, ok := second[name]; !ok || !bytes.Equal(b, other) {
			return Snapshot{}, ErrBusy
		}
	}
	s := Snapshot{version, time.Now().UTC(), first}
	if !s.valid(version) {
		return Snapshot{}, ErrSource
	}
	return s, nil
}

// Restore publishes a verified tree under a new name. Never merge with
// existing state, activate a service or execute files from the archive.
func (s Snapshot) Restore(target string) error {
	if !s.valid(s.Version) || !filepath.IsAbs(target) || target != filepath.Clean(target) || target == "/" {
		return ErrInvalid
	}
	parent := filepath.Dir(target)
	tmp, err := os.MkdirTemp(parent, ".vpnguard-copy-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, b := range s.Files {
		dst := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return err
		}
		if err := storage.CreateExclusive(dst, b, 0600); err != nil {
			return err
		}
		got, err := os.ReadFile(dst)
		if err != nil || !bytes.Equal(b, got) {
			return ErrInvalid
		}
	}
	if err := filepath.WalkDir(tmp, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return storage.SyncDir(p)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return storage.SyncDir(parent)
}
