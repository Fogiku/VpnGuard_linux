//go:build corepilot

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"vpnguard/internal/core/store"
)

// A pilot only opens a fresh verified copy. No slot, backup keys, policy or
// expected audit value are provided by the launcher.
func checkCopy(ctx context.Context, src string, out io.Writer) (err error) {
	if !filepath.IsAbs(src) || filepath.Clean(src) != src {
		return store.ErrIntegrity
	}
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode() != 0600 || info.Sys().(*syscall.Stat_t).Nlink != 1 ||
		int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return store.ErrIntegrity
	}
	// SQLite stores user_version as a big-endian integer at offset 60.
	// Open below also checks the actual DDL, indexes, references and journal.
	var header [4]byte
	if _, err := f.ReadAt(header[:], 60); err != nil {
		return err
	}
	version := binary.BigEndian.Uint32(header[:])
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	receipt := store.Receipt{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}
	dir, err := os.MkdirTemp(filepath.Dir(src), ".verify-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	path := filepath.Join(dir, "current.db")
	if err := store.RestoreCopy(ctx, src, path, receipt); err != nil {
		return err
	}
	head, err := inspectCopy(ctx, path)
	if err != nil {
		return err
	}
	// Rehearse the known schema-only change without selecting its output.
	// Existing v3 databases already exercised the current reader above.
	if version == 2 {
		migrated := filepath.Join(dir, "next.db")
		if _, err := store.MigrateCopy(ctx, path, migrated, receipt); err != nil {
			return err
		}
		next, err := inspectCopy(ctx, migrated)
		if err != nil {
			return err
		}
		if next != head {
			return store.ErrDiverged
		}
	}
	_, err = fmt.Fprintf(out, "vpnguard.core-copy.v1 %d %d %s %d %s\n", version, n, receipt.SHA256, head.Sequence, head.Digest)
	return err
}

func inspectCopy(ctx context.Context, path string) (head store.AuditCheckpoint, err error) {
	s, err := store.Open(ctx, path)
	if err != nil {
		return head, err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	pending, err := s.Pending(ctx, "")
	if err != nil {
		return head, err
	}
	if len(pending) != 0 {
		return head, store.ErrUnresolved
	}
	return s.NextAuditCheckpoint(ctx, store.AuditGenesis())
}
