package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// BackupSchedule is run by a trusted host for a single installation. Use
// separate private directories for the live DB, receiver, sealed files and
// catalog. Protect both the receiver and catalog against external rollback.
// Set retention explicitly. No job starts automatically when opening a store.
type BackupSchedule struct {
	Archive, Catalog string
	Receiver         AuditReceiver
	Interval         time.Duration
	Retention        BackupRetention
}

type BackupRun struct {
	Latest  BackupPoint
	Next    time.Time
	Created bool
	Removed int
}

const scheduleFile = "backup-catalog.v1"

type scheduleCatalog struct {
	Installation string
	Points       []BackupPoint
	Head         AuditCheckpoint
}

func (b BackupSchedule) lock(ctx context.Context, database string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, err := lockArchive(b.Catalog)
	if err != nil {
		return nil, err
	}
	// Compare directories by inode, including aliases through parent links.
	dirs := []string{b.Catalog, b.Archive, b.Receiver.Directory, filepath.Dir(database)}
	var seen []os.FileInfo
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			d.Close()
			return nil, ErrIntegrity
		}
		for _, prior := range seen {
			if os.SameFile(info, prior) {
				d.Close()
				return nil, ErrIntegrity
			}
		}
		seen = append(seen, info)
	}
	return d, nil
}

func (c scheduleCatalog) encode() ([]byte, error) {
	if len(c.Points) == 0 || len(c.Points) > MaxBatch || c.Head.Sequence <= 0 || len(c.Head.Digest) != 64 {
		return nil, ErrIntegrity
	}
	var prev time.Time
	for _, p := range c.Points {
		if !p.SavedAt.After(prev) || p.Receipt.Bytes <= 0 || len(p.Receipt.SHA256) != 64 {
			return nil, ErrIntegrity
		}
		prev = p.SavedAt
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return append(sum[:], raw...), nil
}

// Check the entire canonical record. The checksum detects corruption.
// It is not a substitute for protecting the external catalog.
func (b BackupSchedule) read(d *os.File) (scheduleCatalog, error) {
	var zero, c scheduleCatalog
	fd, err := syscall.Openat(int(d.Fd()), scheduleFile, syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return zero, err
	}
	f := os.NewFile(uintptr(fd), scheduleFile)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return zero, err
	}
	if st.Mode != syscall.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > 32<<10 {
		return zero, ErrIntegrity
	}
	data, err := io.ReadAll(io.LimitReader(f, 32<<10))
	if err != nil {
		return zero, err
	}
	if len(data) <= sha256.Size || json.Unmarshal(data[sha256.Size:], &c) != nil || c.Installation != b.Receiver.Installation {
		return zero, ErrIntegrity
	}
	want, err := c.encode()
	if err != nil || !bytes.Equal(want, data) {
		return zero, ErrIntegrity
	}
	return c, d.Sync()
}

func (c scheduleCatalog) save(ctx context.Context, d *os.File) error {
	data, err := c.encode()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(d.Name(), ".catalog-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close(), ctx.Err()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(d.Name(), scheduleFile)); err != nil {
		return err
	}
	return d.Sync()
}

// Initialize takes the first verified snapshot. Never initialize implicitly
// after a missing, malformed or unreadable catalog.
func (b BackupSchedule) Initialize(ctx context.Context, s *Store, now time.Time) (BackupRun, error) {
	return b.tick(ctx, s, now, firstSnapshot)
}

// RunDue makes at most one snapshot after a missed interval. A failed
// publication can leave an unmanaged file. Never infer trust from its name.
func (b BackupSchedule) RunDue(ctx context.Context, s *Store, now time.Time) (BackupRun, error) {
	return b.tick(ctx, s, now, scheduledSnapshot)
}

// Snapshot takes a fresh recovery point even between scheduled runs.
// Quiesce all writers first for an offline update. This moves the next
// scheduled deadline and consumes a catalog slot under the same retention
// policy. Never discard protected snapshots to accommodate a burst.
func (b BackupSchedule) Snapshot(ctx context.Context, s *Store, now time.Time) (BackupRun, error) {
	return b.tick(ctx, s, now, forcedSnapshot)
}

type snapshotMode int

const (
	firstSnapshot snapshotMode = iota
	scheduledSnapshot
	forcedSnapshot
)

func (b BackupSchedule) tick(ctx context.Context, s *Store, now time.Time, mode snapshotMode) (BackupRun, error) {
	var run BackupRun
	if !b.valid(s, now) {
		return run, ErrIntegrity
	}
	p := b.Retention
	d, err := b.lock(ctx, s.path)
	if err != nil {
		return run, err
	}
	defer d.Close()
	c, err := b.read(d)
	if mode == firstSnapshot {
		if err == nil {
			return run, os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			return run, err
		}
		c.Installation = b.Receiver.Installation
	} else {
		if err != nil {
			return run, err
		}
		run.Latest = c.Points[len(c.Points)-1]
		run.Next = run.Latest.SavedAt.Add(b.Interval)
		if now.Before(run.Latest.SavedAt) || mode == forcedSnapshot && now.Equal(run.Latest.SavedAt) {
			return run, ErrIntegrity
		}
		if mode == scheduledSnapshot && now.Before(run.Next) {
			return run, nil
		}
		if len(c.Points) >= MaxBatch {
			return run, ErrStoragePressure
		}
		if _, err = s.NextAuditCheckpoint(ctx, c.Head); err != nil {
			return run, err
		}
	}
	anchor, err := b.Receiver.Load(ctx)
	if err != nil {
		return run, err
	}
	point, err := s.ArchiveBackup(ctx, b.Archive, now)
	if err != nil {
		return run, err
	}
	report, err := b.verify(ctx, c, point, anchor)
	if err != nil {
		return run, err
	}
	c.Head = report.Head
	c.Points = append(c.Points, point)
	// Recheck the external anchor under its lock during publication only.
	receiver, err := b.Receiver.lock(ctx, s.path)
	if err != nil {
		return run, err
	}
	current, err := b.Receiver.read(receiver)
	if err == nil && current != anchor {
		err = ErrDiverged
	}
	if err == nil {
		err = c.save(ctx, d)
	}
	receiver.Close()
	if err != nil {
		return run, err
	}
	run = BackupRun{Latest: point, Next: point.SavedAt.Add(b.Interval), Created: true}
	// Save the new recovery point before cleanup. On ambiguous cleanup
	// failure preserve the latest point and reconcile missing old files offline.
	run.Removed, err = PruneBackups(ctx, b.Archive, c.Points, now, anchor, p)
	if run.Removed > 0 {
		c.Points = c.Points[run.Removed:]
		err = errors.Join(err, c.save(ctx, d))
	}
	return run, err
}

// Even without a prune, a catalog update must not forget a subscriber's
// acknowledgements. These can advance independently of the audit head.
func (b BackupSchedule) verify(ctx context.Context, c scheduleCatalog, point BackupPoint, anchor AuditCheckpoint) (RestoreReport, error) {
	if len(c.Points) == 0 {
		return RehearseBackup(ctx, b.Archive, point, anchor)
	}
	d, err := lockArchive(b.Archive)
	if err != nil {
		return RestoreReport{}, err
	}
	defer d.Close()
	prefix := archivePrefix{head: c.Head, cursors: make(map[string]int64)}
	prior, err := rehearse(ctx, b.Archive, c.Points[len(c.Points)-1], c.Head, &prefix)
	if err != nil {
		return RestoreReport{}, err
	}
	if prior.Head != c.Head {
		return RestoreReport{}, ErrDiverged
	}
	next, err := rehearse(ctx, b.Archive, point, anchor, &prefix)
	if err != nil {
		return RestoreReport{}, err
	}
	if prior.Schema != next.Schema {
		return RestoreReport{}, ErrDiverged
	}
	return next, nil
}

// Run waits for the persisted deadline, coalesces missed ticks, and exits
// on cancellation or failure. The owner is responsible for alarms/restarts.
func (b BackupSchedule) Run(ctx context.Context, s *Store) error {
	for {
		result, err := b.RunDue(ctx, s, time.Now())
		if err != nil {
			return err
		}
		delay := time.Until(result.Next)
		if delay <= 0 {
			delay = b.Interval
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// RestoreLatest creates an offline database at a fresh name. The caller
// owns the returned store. On failure inspect the destination before retrying.
// Never fall back to an older generation or activate any executor here.
func (b BackupSchedule) RestoreLatest(ctx context.Context, dst string) (*Store, BackupPoint, error) {
	var zero BackupPoint
	d, err := b.lock(ctx, dst)
	if err != nil {
		return nil, zero, err
	}
	defer d.Close()
	catalog, err := b.read(d)
	if err != nil {
		return nil, zero, err
	}
	point := catalog.Points[len(catalog.Points)-1]
	parent := filepath.Dir(dst)
	tmp, err := os.MkdirTemp(parent, ".restore-")
	if err != nil {
		return nil, zero, err
	}
	defer os.RemoveAll(tmp)
	candidate := filepath.Join(tmp, "candidate.db")
	if err = RestoreCopy(ctx, point.Path(b.Archive), candidate, point.Receipt); err != nil {
		return nil, zero, err
	}
	// Hold the receiver stable from the first audit check through publication.
	receiver, err := b.Receiver.lock(ctx, dst)
	if err != nil {
		return nil, zero, err
	}
	defer receiver.Close()
	required, err := b.Receiver.read(receiver)
	if err != nil {
		return nil, zero, err
	}
	probe, err := OpenAudited(ctx, candidate, required)
	if err != nil {
		return nil, zero, err
	}
	head, err := probe.NextAuditCheckpoint(ctx, catalog.Head)
	if err = errors.Join(err, probe.Close(), ctx.Err()); err != nil {
		return nil, zero, err
	}
	if head != catalog.Head {
		return nil, zero, ErrIntegrity
	}
	if err = errors.Join(noSidecars(candidate), noSidecars(dst)); err != nil {
		return nil, zero, err
	}
	if err = os.Link(candidate, dst); err != nil {
		return nil, zero, err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return nil, zero, err
	}
	if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
		return nil, zero, err
	}
	s, err := OpenAudited(ctx, dst, required)
	if err != nil {
		return nil, zero, err
	}
	return s, point, nil
}

func (b BackupSchedule) valid(s *Store, now time.Time) bool {
	p := b.Retention
	// Reserve a slot for a new snapshot before any old one can be pruned.
	return s != nil && !now.IsZero() && b.Interval > 0 && p.Keep >= 1 && p.Keep < MaxBatch && p.MinAge > 0 &&
		(p.MinAge-1)/b.Interval < MaxBatch-1 && p.Limit >= 1 && p.Limit <= MaxBatch
}

// VerifyLive is a startup fence for a host with required backups. The
// active store is exclusively owned and workers have not started yet.
// Even between deadlines, reject an older journal or a regressed subscriber
// cursor before recovery can change a resource. Do not select any slot.
func (b BackupSchedule) VerifyLive(ctx context.Context, s *Store, now time.Time) error {
	if !b.valid(s, now) {
		return ErrIntegrity
	}
	d, err := b.lock(ctx, s.path)
	if err != nil {
		return err
	}
	defer d.Close()
	c, err := b.read(d)
	if err != nil {
		return err
	}
	latest := c.Points[len(c.Points)-1]
	if now.Before(latest.SavedAt) {
		return ErrIntegrity
	}
	archive, err := lockArchive(b.Archive)
	if err != nil {
		return err
	}
	defer archive.Close()
	prefix := archivePrefix{head: c.Head, cursors: make(map[string]int64)}
	report, err := rehearse(ctx, b.Archive, latest, c.Head, &prefix)
	if err != nil {
		return err
	}
	var schema int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return err
	}
	if report.Head != c.Head || schema != report.Schema {
		return ErrDiverged
	}
	if _, err := s.NextAuditCheckpoint(ctx, c.Head); err != nil {
		return err
	}
	if err := prefix.checkStreams(ctx, s); err != nil {
		return err
	}
	// Pin the receiver while validating the active database. Another host
	// cannot move the required prefix between loading it and checking it.
	receiver, err := b.Receiver.lock(ctx, s.path)
	if err != nil {
		return err
	}
	defer receiver.Close()
	anchor, err := b.Receiver.read(receiver)
	if err != nil {
		return err
	}
	_, err = s.NextAuditCheckpoint(ctx, anchor)
	return err
}
