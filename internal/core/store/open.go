// Package store persists Core policy operations in a private SQLite database.
// It has no access to the agent's database or to the network executor.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/ncruces/go-sqlite3/driver"
)

//go:embed schema.sql
var schema string

var ErrIntegrity = errors.New("incompatible or inconsistent core database")

type Store struct {
	path      string
	db        *sql.DB
	now       func() time.Time
	available func(string) (int64, error)
}

func (s *Store) Close() error { return s.db.Close() }

// Create requires a new file under a trusted, private directory. On error
// leave the incomplete file for inspection; never overwrite existing data.
func Create(ctx context.Context, path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	return open(ctx, path, true, AuditGenesis())
}

// Open rejects unknown versions before opening a writable connection.
func Open(ctx context.Context, path string) (*Store, error) {
	return open(ctx, path, false, AuditGenesis())
}

func connect(path, mode string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	q := url.Values{"mode": {mode}, "_txlock": {"immediate"}, "_pragma": {"busy_timeout(500)", "foreign_keys(ON)", "synchronous(FULL)", "trusted_schema(OFF)"}}
	if mode == "rw" {
		// database/sql can replace a connection. Apply all connection-local
		// limits on every open, including after a cancelled transaction.
		q.Add("_pragma", fmt.Sprintf("max_page_count(%d)", maxDatabasePages))
		q.Add("_pragma", fmt.Sprintf("wal_autocheckpoint(%d)", autoCheckpointFrames))
		q.Add("_pragma", fmt.Sprintf("journal_size_limit(%d)", retainedWALBytes))
	}
	u.RawQuery = q.Encode()
	db, err := driver.Open(u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func open(ctx context.Context, path string, create bool, required AuditCheckpoint) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrIntegrity
	}
	if !create {
		ro, err := connect(path, "ro")
		if err != nil {
			return nil, err
		}
		err = validate(ctx, ro, required)
		ro.Close()
		if err != nil {
			return nil, err
		}
	}
	db, err := connect(path, "rw")
	if err != nil {
		return nil, err
	}
	if create {
		_, err = db.ExecContext(ctx, "PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;"+schema+"COMMIT;")
	}
	if err == nil {
		err = validate(ctx, db, required)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{path: path, db: db, now: time.Now, available: availableBytes}, nil
}

func validate(ctx context.Context, db *sql.DB, required AuditCheckpoint) error {
	var version, keys, sync int
	var mode string
	err := db.QueryRowContext(ctx, `SELECT user_version,foreign_keys,synchronous,journal_mode
 FROM pragma_user_version,pragma_foreign_keys,pragma_synchronous,pragma_journal_mode`).Scan(&version, &keys, &sync, &mode)
	if err != nil {
		return err
	}
	expectedSchema, err := schemaFor(version)
	if err != nil || keys != 1 || sync != 2 || mode != "wal" {
		return ErrIntegrity
	}
	// Compare actual DDL, including indexes and triggers, with a pristine schema.
	ref, err := driver.Open(":memory:")
	if err != nil {
		return err
	}
	defer ref.Close()
	if _, err = ref.ExecContext(ctx, expectedSchema); err != nil {
		return err
	}
	const ddl = "SELECT group_concat(sql,char(0) ORDER BY type,name) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'"
	var expected, actual, integrity string
	if err = ref.QueryRowContext(ctx, ddl).Scan(&expected); err != nil {
		return err
	}
	if err = db.QueryRowContext(ctx, ddl).Scan(&actual); err != nil {
		return err
	}
	if expected != actual {
		return ErrIntegrity
	}
	if err = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		return err
	}
	var broken int
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)
 OR EXISTS(SELECT 1 FROM operations o LEFT JOIN checkpoints c ON o.id=c.operation_id WHERE c.body IS NULL)
 OR NOT EXISTS(SELECT 1 FROM streams WHERE stream='policy')
 OR EXISTS(SELECT 1 FROM streams a WHERE a.stream GLOB 'subscriber.policy:*' AND NOT EXISTS
 (SELECT 1 FROM revisions r WHERE r.scope=substr(a.stream,length('subscriber.policy:')+1,
 instr(substr(a.stream,length('subscriber.policy:')+1),':')-1) AND r.revision=a.watermark))
 OR EXISTS(SELECT 1 FROM streams a WHERE a.stream GLOB 'ack.policy:*' AND NOT EXISTS
 (SELECT 1 FROM revisions r WHERE r.scope=substr(a.stream,length('ack.policy:')+1) AND r.revision=a.watermark))
 OR EXISTS(SELECT 1 FROM operations o
 LEFT JOIN streams a ON a.stream='ack.policy:'||o.scope
 LEFT JOIN outbox e ON e.event_id=o.id AND e.operation_id=o.id AND e.stream='policy'
 WHERE o.phase='committed' AND (o.base_revision>=coalesce(a.watermark,0)) != (e.event_id IS NOT NULL))
 OR EXISTS(SELECT 1 FROM operations o WHERE o.phase IS NOT
 (SELECT a.result FROM audit a WHERE a.operation_id=o.id ORDER BY a.sequence DESC LIMIT 1))
 OR EXISTS(SELECT 1 FROM reservations r JOIN operations o ON r.operation_id=o.id
 WHERE o.phase IN ('committed','compensated'))`).Scan(&broken); err != nil {
		return err
	}
	if integrity != "ok" || broken != 0 {
		return ErrIntegrity
	}
	if err = validateStreams(ctx, db); err != nil {
		return err
	}
	return checkJournal(ctx, db, required)
}
