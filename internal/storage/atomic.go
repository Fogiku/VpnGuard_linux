// Package storage owns file-level guarantees shared by gateway transactions.
package storage

import (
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
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return SyncDir(dir)
}
