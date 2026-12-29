package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"vpnguard/internal/netapi"
)

// One protected directory per disposable network namespace. The launcher
// keeps it outside all Core backups. The hash detects torn writes only.
type selection struct {
	Namespace         string
	Epoch, Generation uint64
	Binding           [32]byte
	Released          bool
}

type lease struct {
	*os.File
	current selection
}

func (s selection) encode() []byte {
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return append(sum[:], b...)
}

func (l *lease) save(s selection) error {
	tmp, err := os.CreateTemp(l.Name(), ".owner-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(s.encode())
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(l.Name(), "owner.v1")); err != nil {
		return err
	}
	if err = l.Sync(); err != nil {
		return err
	}
	l.current = s
	return nil
}

func private(f *os.File, mode os.FileMode) bool {
	st, err := f.Stat()
	if err != nil || st.Mode() != mode {
		return false
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && (st.IsDir() || stat.Nlink == 1)
}

func acquire(root string, want selection) (*lease, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || want.Epoch == 0 || want.Generation == 0 || want.Namespace == "" || want.Released {
		return nil, netapi.ErrInvalid
	}
	d, err := os.OpenFile(root, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	if !private(d, os.ModeDir|0700) || syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, netapi.ErrDenied
	}
	l := &lease{File: d}
	f, err := os.OpenFile(filepath.Join(root, "owner.v1"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		names, e := d.Readdirnames(1)
		if want.Epoch != 1 || !errors.Is(e, io.EOF) || len(names) != 0 {
			return nil, netapi.ErrDenied
		}
	} else if err != nil {
		return nil, err
	} else {
		defer f.Close()
		if !private(f, 0600) {
			return nil, netapi.ErrDenied
		}
		b, e := io.ReadAll(io.LimitReader(f, 4097))
		var old selection
		if e != nil || len(b) <= 32 || len(b) > 4096 || json.Unmarshal(b[32:], &old) != nil || !bytes.Equal(b, old.encode()) || old.Namespace != want.Namespace {
			return nil, netapi.ErrInvalid
		}
		if old.Released {
			if want.Epoch != old.Epoch+1 || want.Generation <= old.Generation {
				return nil, netapi.ErrDenied
			}
		} else if old != want {
			return nil, netapi.ErrDenied
		}
	}
	if err = l.save(want); err != nil {
		return nil, err
	}
	ok = true
	return l, nil
}

func (l *lease) directory() (string, error) {
	dir := filepath.Join(l.Name(), fmt.Sprintf("epoch-%d", l.current.Epoch))
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	return dir, l.Sync()
}
