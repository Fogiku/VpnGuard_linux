package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/ncruces/go-sqlite3/driver"
	"vpnguard/internal/core/operation"
)

// Receipt must be retained separately from the snapshot by a trusted caller.
// It detects corruption, not rollback or replacement of both files.
type Receipt struct {
	Bytes  int64
	SHA256 string
}

// Backup takes a consistent SQLite snapshot, including committed WAL pages.
// It leases this Store's single connection for the copy, not for validation.
func (s *Store) Backup(ctx context.Context, dst string) (Receipt, error) {
	return stage(ctx, dst, func(path string) error {
		c, err := s.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer c.Close()
		tx, err := c.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// Pin a read snapshot before stepping to avoid restarts under write load.
		var version int
		if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if _, err = schemaFor(version); err != nil {
			return err
		}
		var size int64
		if err = tx.QueryRowContext(ctx, "SELECT page_size*page_count FROM pragma_page_size,pragma_page_count").Scan(&size); err != nil {
			return err
		}
		if err = checkCopySpace(s.available, path, size); err != nil {
			return err
		}
		return c.Raw(func(raw any) (err error) {
			src := raw.(driver.Conn).Raw()
			b, err := src.BackupInit("main", path)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, b.Close()) }()
			for {
				if err = ctx.Err(); err != nil {
					return err
				}
				done, err := b.Step(64)
				if err != nil || done {
					return err
				}
			}
		})
	}, nil)
}

// RestoreCopy creates a separate, verified database for recovery rehearsal.
// It never activates the copy or changes the live store or executor journal.
func RestoreCopy(ctx context.Context, src, dst string, expected Receipt) error {
	if expected.Bytes <= 0 || len(expected.SHA256) != 64 {
		return ErrIntegrity
	}
	if err := noSidecars(src); err != nil {
		return err
	}
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != expected.Bytes {
		return ErrIntegrity
	}
	_, err = stage(ctx, dst, func(path string) error {
		if err := checkCopySpace(availableBytes, path, expected.Bytes); err != nil {
			return err
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, writeErr := io.Copy(out, io.LimitReader(contextReader{ctx, in}, expected.Bytes))
		return errors.Join(writeErr, out.Close())
	}, &expected)
	return err
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func noSidecars(path string) error {
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				return os.ErrExist
			}
			return err
		}
	}
	return nil
}

// The caller owns a trusted destination directory and an unused file name.
// Never replace a file or publish a database that depends on a sidecar.
func stage(ctx context.Context, dst string, fill func(string) error, expected *Receipt) (Receipt, error) {
	var zero Receipt
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	dst, err := filepath.Abs(dst)
	if err != nil {
		return zero, err
	}
	parent := filepath.Dir(dst)
	tmp, err := os.MkdirTemp(parent, ".core-snapshot-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "snapshot.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	if err = fill(path); err != nil {
		return zero, err
	}
	if err = checkCopySpace(availableBytes, path, 0); err != nil {
		return zero, err
	}
	if err = noSidecars(path); err != nil {
		return zero, err
	}
	if err = f.Sync(); err != nil {
		return zero, err
	}
	h := sha256.New()
	size, err := io.Copy(h, contextReader{ctx, f})
	if err != nil {
		return zero, err
	}
	receipt := Receipt{Bytes: size, SHA256: hex.EncodeToString(h.Sum(nil))}
	if expected != nil && receipt != *expected {
		return zero, ErrIntegrity
	}
	// Validate only after checking the externally retained receipt on restore.
	ro, err := connect(path, "ro")
	if err != nil {
		return zero, err
	}
	if err = errors.Join(validateCopy(ctx, ro), ro.Close()); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if err = noSidecars(dst); err != nil {
		return zero, err
	}
	if err = os.Link(path, dst); err != nil {
		return zero, err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return zero, err
	}
	if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
		return zero, err
	}
	return receipt, nil
}

// A sealed copy must also preserve the bodies of completed operations. The
// startup path normally only needs to load bodies of unresolved operations.
func validateCopy(ctx context.Context, db *sql.DB) error {
	if err := validate(ctx, db, AuditGenesis()); err != nil {
		return err
	}
	var broken bool
	err := db.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM applied a JOIN operations o ON a.operation_id=o.id
 WHERE o.phase!='committed' OR a.revision!=o.base_revision+1)
 OR EXISTS(SELECT 1 FROM revisions r WHERE r.revision>0 AND NOT EXISTS
 (SELECT 1 FROM applied a WHERE a.scope=r.scope AND a.revision>=r.revision))
 OR EXISTS(SELECT 1 FROM outbox e JOIN streams s ON e.stream=s.stream JOIN operations o ON e.operation_id=o.id
 WHERE e.sequence>s.watermark OR o.phase!='committed' OR e.stream!='policy' OR e.event_id!=o.id
 OR length(cast(e.payload AS blob))>1024)
 OR (SELECT watermark FROM streams WHERE stream='policy') != (SELECT count(*) FROM operations WHERE phase='committed')`).Scan(&broken)
	if err != nil {
		return err
	}
	if broken {
		return ErrIntegrity
	}
	// A subscriber can still need a commit after its outbox row is gone.
	// Verify the replay source as well as each remaining dispatcher payload.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT o.scope,o.id,o.phase,e.payload FROM operations o
 LEFT JOIN outbox e ON e.event_id=o.id
 WHERE o.phase IN ('committed','compensated') ORDER BY o.scope,o.generation`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var previous string
	var revision int64
	for rows.Next() {
		var scope, id string
		var phase operation.Phase
		var payload sql.NullString
		if err := rows.Scan(&scope, &id, &phase, &payload); err != nil {
			return err
		}
		if phase == operation.Compensated {
			if _, err := read(ctx, tx, id); errors.Is(err, sql.ErrNoRows) {
				return ErrIntegrity
			} else if err != nil {
				return err
			}
			continue
		}
		entry, err := historyEntry(ctx, tx, id)
		if err != nil {
			return err
		}
		if scope != previous {
			previous, revision = scope, 0
		}
		revision++
		if entry.Revision != revision {
			return ErrIntegrity
		}
		if payload.Valid {
			expected, err := policyPayload(scope, revision)
			if err != nil || payload.String != string(expected) {
				return ErrIntegrity
			}
		}
	}
	return rows.Err()
}
