package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// BackupPoint belongs in a trusted, installation-specific catalog outside
// the backup directory. Only ArchiveBackup creates managed snapshot names.
// File timestamps and directory listings never authorize removal.
type BackupPoint struct {
	SavedAt time.Time
	Receipt Receipt
}

// Path locates this sealed snapshot for RestoreCopy.
func (p BackupPoint) Path(dir string) string {
	return filepath.Join(dir, "core-backup-"+p.SavedAt.UTC().Format("20060102T150405.000000000Z")+".db")
}

// All archive writers must use this lock and a dedicated private directory
// under a trusted parent. Do not mix in active stores or migration inputs.
func lockArchive(dir string) (*os.File, error) {
	if dir == "" || filepath.Clean(dir) != dir {
		return nil, ErrIntegrity
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, ErrIntegrity
	}
	d, err := lockDirectory(dir)
	if err != nil {
		return nil, err
	}
	if got, err := d.Stat(); err != nil || !os.SameFile(info, got) {
		d.Close()
		return nil, ErrIntegrity
	}
	return d, nil
}

// ArchiveBackup seals a new snapshot. Persist the returned point before
// scheduling cleanup. A lost catalog entry leaves an unmanaged file.
func (s *Store) ArchiveBackup(ctx context.Context, dir string, at time.Time) (BackupPoint, error) {
	if at.IsZero() {
		return BackupPoint{}, ErrIntegrity
	}
	d, err := lockArchive(dir)
	if err != nil {
		return BackupPoint{}, err
	}
	defer d.Close()
	live, err := os.Stat(filepath.Dir(s.path))
	if err != nil {
		return BackupPoint{}, err
	}
	archive, err := d.Stat()
	if err != nil {
		return BackupPoint{}, err
	}
	if os.SameFile(live, archive) {
		return BackupPoint{}, ErrIntegrity
	}
	point := BackupPoint{SavedAt: at.UTC()}
	point.Receipt, err = s.Backup(ctx, point.Path(dir))
	if err != nil {
		return BackupPoint{}, err
	}
	return point, nil
}

// RestoreReport describes the verified snapshot. Elapsed includes the
// copy, open and inspection, excluding disposal and host-level recovery.
type RestoreReport struct {
	Schema                     int
	Head                       AuditCheckpoint
	Committed, Pending, Outbox int64
	Elapsed                    time.Duration
}

// RehearseBackup restores only Core SQLite metadata into a fresh private
// directory. Check the installation's external audit prefix, never select
// the result as active, and discard the temporary copy before returning.
func RehearseBackup(ctx context.Context, dir string, point BackupPoint, required AuditCheckpoint) (RestoreReport, error) {
	if required.Sequence <= 0 {
		return RestoreReport{}, ErrIntegrity
	}
	d, err := lockArchive(dir)
	if err != nil {
		return RestoreReport{}, err
	}
	defer d.Close()
	return rehearse(ctx, dir, point, required, nil)
}

// Acknowledgements advance streams without appending to the audit chain.
// Track each cursor across the window, including independent subscribers.
type archivePrefix struct {
	head    AuditCheckpoint
	cursors map[string]int64
}

func (a *archivePrefix) checkStreams(ctx context.Context, s *Store) error {
	rows, err := s.db.QueryContext(ctx, "SELECT stream,watermark FROM streams")
	if err != nil {
		return err
	}
	defer rows.Close()
	missing := len(a.cursors)
	for rows.Next() {
		var name string
		var cursor int64
		if err := rows.Scan(&name, &cursor); err != nil {
			return err
		}
		if prior, ok := a.cursors[name]; ok {
			if cursor < prior {
				return ErrDiverged
			}
			missing--
		}
		a.cursors[name] = cursor
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if missing != 0 {
		return ErrDiverged
	}
	return nil
}

func rehearse(ctx context.Context, dir string, p BackupPoint, required AuditCheckpoint, prefix *archivePrefix) (report RestoreReport, err error) {
	start := time.Now()
	if p.SavedAt.IsZero() {
		return report, ErrIntegrity
	}
	src := p.Path(dir)
	info, err := os.Lstat(src)
	if err != nil {
		return report, err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return report, ErrIntegrity
	}
	tmp, err := os.MkdirTemp(dir, ".restore-")
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	path := filepath.Join(tmp, "core.db")
	if err = RestoreCopy(ctx, src, path, p.Receipt); err != nil {
		return report, err
	}
	// RestoreCopy has already checked the complete schema, history, outbox
	// and checkpoint bodies against the private copy and its external receipt.
	s, err := open(ctx, path, false, required)
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	previous := required
	if prefix != nil {
		previous = prefix.head
		if err := prefix.checkStreams(ctx, s); err != nil {
			return RestoreReport{}, err
		}
	}
	report.Head, err = s.NextAuditCheckpoint(ctx, previous)
	if err != nil {
		return RestoreReport{}, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT user_version,
 (SELECT watermark FROM streams WHERE stream='policy'),
 (SELECT count(*) FROM operations WHERE phase NOT IN ('committed','compensated')),
 (SELECT count(*) FROM outbox)
 FROM pragma_user_version`).Scan(&report.Schema, &report.Committed, &report.Pending, &report.Outbox)
	if err != nil {
		return RestoreReport{}, err
	}
	report.Elapsed = time.Since(start)
	return report, nil
}

// BackupRetention protects the newest Keep snapshots and every snapshot
// younger than MinAge. Limit caps removals per pass. It never authorizes
// deleting operation, replay, idempotency or audit rows inside a database.
type BackupRetention struct {
	Keep   int
	MinAge time.Duration
	Limit  int
}

// PruneBackups receives an oldest-first window of at most MaxBatch trusted
// points, including the newest protected backups. Use a separate window for
// each schema so that migration cannot retire the previous version's fallback.
// The returned count is the removed prefix, including on partial I/O failure.
// Reconcile the external catalog after interruption or a directory sync error.
func PruneBackups(ctx context.Context, dir string, points []BackupPoint, now time.Time, required AuditCheckpoint, policy BackupRetention) (removed int, err error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(points) == 0 || len(points) > MaxBatch || required.Sequence <= 0 || now.IsZero() ||
		policy.MinAge <= 0 || policy.Keep < 1 || policy.Limit < 1 || policy.Limit > MaxBatch {
		return 0, ErrIntegrity
	}
	var n int
	var last time.Time
	for i, p := range points {
		saved := p.SavedAt.UTC()
		if !saved.After(last) || saved.After(now) {
			return 0, ErrIntegrity
		}
		last = saved
		if i < len(points)-policy.Keep && i < policy.Limit && now.Sub(saved) >= policy.MinAge {
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	d, err := lockArchive(dir)
	if err != nil {
		return 0, err
	}
	defer d.Close()
	// Preflight the entire window before the first unlink. Each newer backup
	// must contain the preceding audit prefix, even if a victim predates the
	// externally attested checkpoint. Never prune across an audit fork.
	prefix := archivePrefix{head: AuditGenesis(), cursors: make(map[string]int64)}
	var version int
	for i, p := range points {
		anchor := prefix.head
		if i == len(points)-1 {
			anchor = required
		}
		report, err := rehearse(ctx, dir, p, anchor, &prefix)
		if err != nil {
			return 0, err
		}
		if i > 0 && report.Schema != version {
			return 0, ErrDiverged
		}
		prefix.head, version = report.Head, report.Schema
	}
	defer func() {
		if removed > 0 {
			err = errors.Join(err, d.Sync())
		}
	}()
	for _, p := range points[:n] {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		if err := os.Remove(p.Path(dir)); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}
