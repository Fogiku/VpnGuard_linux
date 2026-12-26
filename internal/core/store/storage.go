package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
)

// Pilot budgets, not a filesystem quota. SQLite enforces the database page
// cap. The WAL admission threshold leaves room for an in-flight transition,
// recovery and outbox acknowledgements, all of which may grow the journal.
const (
	// Low-water mark for new work. Leave capacity for recovery records
	// and a WAL checkpoint even when the database page cap is far away.
	minFreeBytes         = stopWALBytes + recoveryPages*4096
	maxDatabasePages     = 65536
	recoveryPages        = 512
	autoCheckpointFrames = 256
	retainedWALBytes     = 1 << 20
	stopWALBytes         = 8 << 20
)

var ErrStoragePressure = errors.New("insufficient core storage budget")

// StorageStatus reports SQLite pages and the physical WAL length, including
// reusable frames. AvailableBytes is a sample, not a reservation. It is
// negative on hosts without Linux filesystem accounting.
type StorageStatus struct {
	PageBytes, Pages, ReusablePages, MaxPages int64
	RecoveryPages, WALBytes, WALThreshold     int64
	AvailableBytes, ReserveBytes              int64
}

// AdmissionBlocked applies to new scopes, new operations and dispatch claims.
// Read-only retries and completing a claimed operation remain possible.
func (u StorageStatus) AdmissionBlocked() bool {
	return u.MaxPages-u.Pages+u.ReusablePages <= u.RecoveryPages || u.WALBytes >= u.WALThreshold ||
		u.AvailableBytes >= 0 && u.AvailableBytes <= u.ReserveBytes
}

// Storage reads the current pressure indicators. Other connections may change
// them at any time. Admission rechecks under the SQLite write lock.
func (s *Store) Storage(ctx context.Context) (StorageStatus, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return StorageStatus{}, err
	}
	defer tx.Rollback()
	return s.storage(ctx, tx)
}

func (s *Store) storage(ctx context.Context, tx *sql.Tx) (StorageStatus, error) {
	u := StorageStatus{RecoveryPages: recoveryPages, WALThreshold: stopWALBytes}
	err := tx.QueryRowContext(ctx, `SELECT page_size,page_count,freelist_count,max_page_count
 FROM pragma_page_size,pragma_page_count,pragma_freelist_count,pragma_max_page_count`).Scan(&u.PageBytes, &u.Pages, &u.ReusablePages, &u.MaxPages)
	if err != nil {
		return StorageStatus{}, err
	}
	// SQLite cannot lower max_page_count below the size of an existing
	// database. Opening an oversized file must not lift the pilot budget.
	u.MaxPages = min(u.MaxPages, maxDatabasePages)
	u.ReserveBytes = max(minFreeBytes, u.RecoveryPages*u.PageBytes+u.WALThreshold)
	u.AvailableBytes, err = s.available(s.path)
	if err != nil {
		return StorageStatus{}, err
	}
	info, err := os.Lstat(s.path + "-wal")
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return StorageStatus{}, err
	}
	if !info.Mode().IsRegular() {
		return StorageStatus{}, ErrIntegrity
	}
	u.WALBytes = info.Size()
	return u, nil
}

func (s *Store) checkAdmission(ctx context.Context, tx *sql.Tx) error {
	u, err := s.storage(ctx, tx)
	if err != nil {
		return err
	}
	if u.AdmissionBlocked() {
		return fmt.Errorf("%w: %d/%d pages in use, %d WAL bytes, %d bytes available (reserve %d)", ErrStoragePressure, u.Pages-u.ReusablePages, u.MaxPages, u.WALBytes, u.AvailableBytes, u.ReserveBytes)
	}
	return nil
}

// A large candidate may consume several pages after the initial check.
// Recheck in the same transaction so the admission itself cannot spend
// the reserve. SQLite can append additional WAL frames at commit time.
func (s *Store) commitAdmission(ctx context.Context, tx *sql.Tx) error {
	if err := s.checkAdmission(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// CheckpointResult reports SQLite's WAL counters. A passive pass can leave
// frames pending even without Busy when a reader holds an old snapshot.
type CheckpointResult struct {
	Busy                 bool
	Frames, Checkpointed int64
}

// Checkpoint runs a passive checkpoint unless truncate is requested for
// maintenance. Truncation may wait for readers up to the busy timeout and
// report Busy. Retry after readers release their snapshots. Never remove a
// live WAL file directly.
func (s *Store) Checkpoint(ctx context.Context, truncate bool) (CheckpointResult, error) {
	query := "PRAGMA main.wal_checkpoint(PASSIVE)"
	if truncate {
		query = "PRAGMA main.wal_checkpoint(TRUNCATE)"
	}
	var result CheckpointResult
	err := s.db.QueryRowContext(ctx, query).Scan(&result.Busy, &result.Frames, &result.Checkpointed)
	if err != nil {
		return CheckpointResult{}, err
	}
	return result, nil
}

// A copy must not consume the destination's recovery margin. Recheck
// before publication as free space can change during the copy.
func checkCopySpace(available func(string) (int64, error), path string, size int64) error {
	free, err := available(path)
	if err != nil {
		return err
	}
	if size < 0 || free >= 0 && free-size <= minFreeBytes {
		return ErrStoragePressure
	}
	return nil
}

// WALReport describes one bounded pass. Before and After are samples, not
// reservations. A held reader can prevent checkpointing or truncation.
// Admission still checks the current budget inside every write transaction.
type WALReport struct {
	Before, After       StorageStatus
	Passive             CheckpointResult
	Deferred, Truncated bool
}

// MaintainWAL periodically makes progress even if all new writes are blocked
// by the physical WAL size. Do not wait for a pinned reader to drain when
// the passive checkpoint is incomplete. A later pass retries from SQLite's
// current state. Never unlink sidecars or delete history to recover space.
func (s *Store) MaintainWAL(ctx context.Context) (WALReport, error) {
	var r WALReport
	var err error
	r.Before, err = s.Storage(ctx)
	if err != nil {
		return r, err
	}
	u := r.Before
	r.After = u
	if u.WALBytes == 0 {
		return r, nil
	}
	// SQLite can grow the main file during a checkpoint. Preserve a
	// recovery margin even when a long-lived reader left a very large WAL.
	if u.AvailableBytes >= 0 && u.AvailableBytes-u.WALBytes <= u.RecoveryPages*u.PageBytes {
		r.Deferred = true
		return r, nil
	}
	r.Passive, err = s.Checkpoint(ctx, false)
	if err != nil {
		return r, err
	}
	r.Deferred = r.Passive.Busy || r.Passive.Frames > r.Passive.Checkpointed
	// Below the stop threshold SQLite reuses frames. Avoid a blocking
	// TRUNCATE (and growing a new journal) on the normal write path.
	if !r.Deferred && u.WALBytes >= u.WALThreshold {
		result, err := s.Checkpoint(ctx, true)
		if err != nil {
			return r, err
		}
		r.Deferred = result.Busy
		r.Truncated = !result.Busy && result.Frames == 0
	}
	r.After, err = s.Storage(ctx)
	return r, err
}
