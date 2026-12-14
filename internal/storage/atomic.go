// Package storage owns file-level guarantees shared by gateway transactions.
package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

func SyncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	} // Simulator: directory fsync is unavailable.
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Replace commits the contents and then the directory entry. A directory
// sync failure after rename means the commit's durability is uncertain.
func Replace(path string, data []byte, mode os.FileMode) error {
	return publish(path, data, mode, os.Rename, SyncDir)
}

// CreateExclusive never replaces an existing client identity.
func CreateExclusive(path string, data []byte, mode os.FileMode) error {
	return publish(path, data, mode, os.Link, SyncDir)
}

// DurabilityError indicates a visible commit with uncertain persistence.
type DurabilityError struct{ Err error }

func (e *DurabilityError) Error() string {
	return fmt.Sprintf("file committed but directory sync failed: %v", e.Err)
}
func (e *DurabilityError) Unwrap() error { return e.Err }

func publish(path string, data []byte, mode os.FileMode, commit func(string, string) error, syncDir func(string) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = commit(tmp, path); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return &DurabilityError{err}
	}
	return nil
}
