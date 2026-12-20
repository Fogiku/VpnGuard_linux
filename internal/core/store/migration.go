package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
)

// Keep the migration schema-only. In particular it must never replay entries
// in the journal to reconstruct committed or pending metadata.
const v2ToV3 = `
CREATE INDEX pending_by_id ON operations(id) WHERE phase NOT IN ('committed','compensated');
PRAGMA user_version=3;
`

func schemaFor(version int) (string, error) {
	switch version {
	case 2:
		return schema, nil
	case 3:
		return schema + v2ToV3, nil
	default:
		return "", ErrIntegrity
	}
}

// MigrateCopy upgrades a sealed v2 backup to a separate, verified v3 backup.
// The v2 receipt and original must be retained for rollback. There is no
// automatic upgrade on Open and no switch of the running database.
func MigrateCopy(ctx context.Context, src, dst string, expected Receipt) (Receipt, error) {
	var zero Receipt
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	dir, err := os.MkdirTemp(filepath.Dir(dst), ".core-migration-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "working.db")
	if err = RestoreCopy(ctx, src, path, expected); err != nil {
		return zero, err
	}
	if err = upgradeCopy(ctx, path); err != nil {
		return zero, err
	}
	// Reopen with schema verification before sealing the committed WAL pages.
	migrated, err := Open(ctx, path)
	if err != nil {
		return zero, err
	}
	defer migrated.Close()
	return migrated.Backup(ctx, dst)
}

func upgradeCopy(ctx context.Context, path string) (err error) {
	working, err := Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, working.Close()) }()
	tx, err := working.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = applyV3(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func applyV3(ctx context.Context, tx *sql.Tx) error {
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 2 {
		return ErrIntegrity
	}
	if _, err := tx.ExecContext(ctx, v2ToV3); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 3 {
		return ErrIntegrity
	}
	return nil
}
