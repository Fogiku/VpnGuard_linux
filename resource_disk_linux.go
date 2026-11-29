package main

import "syscall"

func resourceDisk(path string) *byteUsage {
	var stat syscall.Statfs_t
	if syscall.Statfs(path, &stat) != nil || stat.Blocks == 0 || stat.Bsize <= 0 || stat.Bfree > stat.Blocks {
		return nil
	}
	return &byteUsage{(stat.Blocks - stat.Bfree) * uint64(stat.Bsize), stat.Blocks * uint64(stat.Bsize)}
}
