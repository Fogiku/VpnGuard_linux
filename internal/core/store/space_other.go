//go:build !linux

package store

// Only Linux is a pilot runtime. Keep offline tools on other platforms
// compatible with the original SQLite and WAL budgets.
func availableBytes(string) (int64, error) { return -1, nil }
