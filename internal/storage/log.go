package storage

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var logName = regexp.MustCompile(`^vpnguard-([0-9]{8})\.log(\.1)?$`)

type Journal struct {
	mu                    sync.Mutex
	FileBytes, TotalBytes int64
	Days                  int
	current               string
}

// Only files owned by this journal are eligible for cleanup. Reserve space
// for the entire current file so normal appends need no directory scan.
func (j *Journal) prune(dir, current string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	remaining := j.TotalBytes - j.FileBytes
	oldest := now.AddDate(0, 0, 1-j.Days).Format("20060102")
	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		match := logName.FindStringSubmatch(entry.Name())
		if match == nil || entry.Name() == current || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if match[1] < oldest || info.Size() > remaining {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
		} else {
			remaining -= info.Size()
		}
	}
	return nil
}
func (j *Journal) Append(dir string, now time.Time, line string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	name := "vpnguard-" + now.Format("20060102") + ".log"
	path := filepath.Join(dir, name)
	if j.current != path {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return err
		}
	}
	line = strings.TrimSuffix(line, "\n") + "\n"
	if int64(len(line)) > j.FileBytes {
		line = line[:j.FileBytes-1] + "\n"
	}
	info, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info != nil {
		if !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
		if info.Size()+int64(len(line)) > j.FileBytes {
			if err := os.Rename(path, path+".1"); err != nil {
				return err
			}
			j.current = ""
		}
	}
	if j.current != path {
		if err := j.prune(dir, name, now); err != nil {
			return err
		}
		j.current = path
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		j.current = ""
		return err
	}
	_, err = f.WriteString(line)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
