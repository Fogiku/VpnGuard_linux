package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// The checkpoint belongs to the private directory, not to an individual
// SQLite slot. All methods require the caller to hold WithActive.
// The opaque digest binds the caller's intent and verified executor receipt.
func (s *Store) handoverPath(scope string) string {
	return filepath.Join(filepath.Dir(s.path), fmt.Sprintf(".handover-%x", sha256.Sum256([]byte(scope))))
}

func (s *Store) HandoverCheckpoint(ctx context.Context, scope string) ([32]byte, bool, error) {
	var zero [32]byte
	if err := ctx.Err(); err != nil {
		return zero, false, err
	}
	path := s.handoverPath(scope)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
		return zero, false, ErrIntegrity
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return zero, false, err
	}
	if len(b) != 32 || [32]byte(b) == zero {
		return zero, false, ErrIntegrity
	}
	return [32]byte(b), true, nil
}

// BeginHandover publishes the complete checkpoint without replacing another.
// An interrupted temporary file alone can never authorize an epoch change.
func (s *Store) BeginHandover(ctx context.Context, scope string, digest [32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if scope == "" || digest == ([32]byte{}) {
		return ErrIntegrity
	}
	path := s.handoverPath(scope)
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".epoch-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(digest[:])
	if err = errors.Join(err, f.Sync(), f.Close(), ctx.Err()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

func (s *Store) checkedHandoverDir(ctx context.Context, scope string, digest [32]byte) (*os.File, error) {
	current, ok, err := s.HandoverCheckpoint(ctx, scope)
	if err != nil {
		return nil, err
	}
	if !ok || current != digest {
		return nil, ErrIntegrity
	}
	return os.Open(filepath.Dir(s.path))
}

// RecheckHandover makes the existing link durable before an explicit retry.
// A crash in BeginHandover may have occurred between link and directory sync.
func (s *Store) RecheckHandover(ctx context.Context, scope string, digest [32]byte) error {
	dir, err := s.checkedHandoverDir(ctx, scope, digest)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// FinishHandover cannot clear a different attempt or a malformed marker.
func (s *Store) FinishHandover(ctx context.Context, scope string, digest [32]byte) error {
	dir, err := s.checkedHandoverDir(ctx, scope, digest)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = os.Remove(s.handoverPath(scope)); err != nil {
		return err
	}
	return dir.Sync()
}
