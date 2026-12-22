package store

import (
	"math"
	"syscall"
)

// Use blocks available to the unprivileged writer. Blocks reserved for root
// cannot be relied on for recovery. Linux reports block counts in frsize.
func availableBytes(path string) (int64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, err
	}
	unit := int64(fs.Frsize)
	if unit <= 0 {
		unit = int64(fs.Bsize)
	}
	if unit <= 0 {
		return 0, ErrStoragePressure
	}
	// Some systems report a negative balance in the unsigned field.
	if fs.Bavail > math.MaxInt64 {
		return 0, nil
	}
	if fs.Bavail > uint64(math.MaxInt64/unit) {
		return math.MaxInt64, nil
	}
	return int64(fs.Bavail) * unit, nil
}
