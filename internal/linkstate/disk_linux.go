// Package linkstate provides locked, crash-safe local storage for each
// endpoint of the pilot management link. No network or Core dependencies.
package linkstate

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxImage = 16 << 10

var ErrState = errors.New("private link state unavailable")

// Slot owns a directory lock and a fixed pair of file names. A failed
// replacement is terminal until the owner reopens and reads the image.
type Slot struct {
	fd      int
	suffix  string
	Binding [32]byte
	failed  bool
}

func Open(dir string, binding [32]byte) (*Slot, error) {
	if binding == [32]byte{} {
		return nil, ErrState
	}
	fd, err := directory(dir)
	if err != nil {
		return nil, err
	}
	return &Slot{fd: fd, Binding: binding}, nil
}

func (s *Slot) Close() error {
	if s.fd < 0 {
		return nil
	}
	fd := s.fd
	s.fd = -1
	return unix.Close(fd)
}
func (s *Slot) Ready() bool { return s.fd >= 0 && !s.failed }
func (s *Slot) Read() ([]byte, error) {
	if !s.Ready() {
		return nil, ErrState
	}
	b, err := readPrivate(s.fd, "telemetry.v1"+s.suffix)
	if err == unix.ENOENT {
		return nil, nil
	}
	if err != nil || len(b) == 0 || len(b) > maxImage {
		return nil, ErrState
	}
	return b, nil
}
func (s *Slot) Replace(b []byte) error {
	if !s.Ready() || len(b) == 0 {
		return ErrState
	}
	s.failed = true
	if replacePrivate(s.fd, "telemetry.v1"+s.suffix, "telemetry.pending"+s.suffix, b) != nil {
		return ErrState
	}
	s.failed = false
	return nil
}
func directory(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, ErrState
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, ErrState
	}
	for _, name := range strings.Split(path[1:], "/") {
		next, e := unix.Openat(fd, name, flags, 0)
		unix.Close(fd)
		if e != nil {
			return -1, ErrState
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return -1, ErrState
	}
	return fd, nil
}

// All names are internal constants with optional numeric suffixes.
func readPrivate(dir int, name string) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Size > maxImage {
		return nil, ErrState
	}
	return io.ReadAll(io.LimitReader(f, maxImage+1))
}

func replacePrivate(dir int, image, pending string, b []byte) error {
	if len(b) > maxImage {
		return ErrState
	}
	var old unix.Stat_t
	if err := unix.Fstatat(dir, pending, &old, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if old.Mode&unix.S_IFMT != unix.S_IFREG || old.Mode&07777 != 0600 || old.Uid != uint32(os.Geteuid()) || old.Nlink != 1 || old.Size > maxImage || unix.Unlinkat(dir, pending, 0) != nil {
			return ErrState
		}
	} else if err != unix.ENOENT {
		return ErrState
	}
	fd, err := unix.Openat(dir, pending, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrState
	}
	f := os.NewFile(uintptr(fd), pending)
	n, err := f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || n != len(b) || unix.Renameat(dir, pending, dir, image) != nil || unix.Fsync(dir) != nil {
		return ErrState
	}
	return nil
}
