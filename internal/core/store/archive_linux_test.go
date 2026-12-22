package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vpnguard/contracts/events"
	op "vpnguard/internal/core/operation"
)

func archiveDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func archive(t *testing.T, s *Store, dir string, day int) BackupPoint {
	t.Helper()
	point, err := s.ArchiveBackup(t.Context(), dir, at(0).Add(time.Duration(day)*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return point
}

func TestArchiveRetentionAndCleanRestore(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "live"))
	dir := archiveDir(t)
	first := emit(t, s, "home", 1)
	points := []BackupPoint{archive(t, s, dir, 1)}
	if err := s.Acknowledge(ctx, first); err != nil {
		t.Fatal(err)
	}
	points = append(points, archive(t, s, dir, 2))
	second := emit(t, s, "home", 2)
	points = append(points, archive(t, s, dir, 3))
	q, p := inputs()
	q.Scope = "other"
	pending, created, err := s.Admit(ctx, q, p)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	pending = move(t, s, pending.ID, op.Claim, op.Evidence{}, 5, op.Applying)
	points = append(points, archive(t, s, dir, 4))
	head, err := s.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// An unlisted archive point cannot be inferred from its name or mtime.
	orphan := BackupPoint{SavedAt: at(1)}.Path(dir)
	if err := os.WriteFile(orphan, []byte("unmanaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(points[0].Path(dir), time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	policy := BackupRetention{Keep: 2, MinAge: 48 * time.Hour, Limit: 1}
	now := points[3].SavedAt
	for _, pass := range []struct {
		now  time.Time
		want int
	}{
		{now, 1}, {now, 1}, {now.Add(24 * time.Hour), 0},
	} {
		n, err := PruneBackups(ctx, dir, points, pass.now, head, policy)
		if err != nil || n != pass.want {
			t.Fatal(n, err)
		}
		for _, removed := range points[:n] {
			if _, err := os.Lstat(removed.Path(dir)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		points = points[n:]
	}
	policy.Keep = 1
	if n, err := PruneBackups(ctx, dir, points, now, head, policy); err != nil || n != 0 {
		t.Fatal("age protection", n, err)
	}
	if got, err := os.ReadFile(orphan); err != nil || string(got) != "unmanaged" {
		t.Fatal(err)
	}
	latest := points[1]
	report, err := RehearseBackup(ctx, dir, latest, head)
	if err != nil || report.Schema != 2 || report.Head != head || report.Committed != 2 || report.Outbox != 1 || report.Pending != 1 {
		t.Fatal(report, err)
	}
	t.Logf("clean restore schema=%d audit=%d committed=%d pending=%d outbox=%d elapsed=%s", report.Schema, report.Head.Sequence, report.Committed, report.Pending, report.Outbox, report.Elapsed)
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 3 {
		t.Fatal(entries, err)
	}

	// Bootstrap an independent directory with only the surviving snapshot,
	// its external receipt and the independently saved audit checkpoint.
	path := filepath.Join(t.TempDir(), "restored")
	if err := RestoreCopy(ctx, latest.Path(dir), path, latest.Receipt); err != nil {
		t.Fatal(err)
	}
	db, err := OpenAudited(ctx, path, head)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.now = func() time.Time { return at(10) }
	if got, err := db.PolicyBatch(ctx, "home", MaxBatch); err != nil || got.Cursor != 1 || !slices.Equal(got.Events, []Event{second}) {
		t.Fatal(got, err)
	}
	if err := db.Acknowledge(ctx, second); err != nil {
		t.Fatal(err)
	}
	reader := subscriber("archive")
	pos := receiveEvent(t, db, reader, events.Position{ProfileID: "home"}, first, true)
	receiveEvent(t, db, reader, pos, second, true)
	if page, err := db.History(ctx, "home", 0, MaxBatch); err != nil || len(page.Entries) != 2 || page.Watermark != 2 {
		t.Fatal(page, err)
	}
	if got, created, err := db.Admit(ctx, q, p); err != nil || created || got.ID != pending.ID || got.Phase != op.Applying {
		t.Fatal(got, created, err)
	}
	if got, err := db.ResolvePending(ctx, pending, fact(pending, 9, p.Target)); err != nil || got.Phase != op.Committed {
		t.Fatal(got, err)
	}
	if got, created, err := db.Admit(ctx, q, p); err != nil || created || got.ID != pending.ID || got.Phase != op.Committed {
		t.Fatal(got, created, err)
	}
	if next, err := db.NextAuditCheckpoint(ctx, head); err != nil || next.Sequence != head.Sequence+1 {
		t.Fatal(next, err)
	}
	count(t, db, "SELECT count(*) FROM reservations", 0)
}

func TestArchiveRetentionPreflight(t *testing.T) {
	ctx := t.Context()
	dir := archiveDir(t)
	s := create(t, filepath.Join(t.TempDir(), "live"))
	emit(t, s, "home", 1)
	first := archive(t, s, dir, 1)
	emit(t, s, "home", 2)
	second := archive(t, s, dir, 2)
	emit(t, s, "home", 3)
	latest := archive(t, s, dir, 3)
	head, err := s.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	points := []BackupPoint{first, second, latest}
	policy := BackupRetention{Keep: 1, MinAge: time.Hour, Limit: 2}
	now := latest.SavedAt
	reject := func(ctx context.Context, points []BackupPoint, anchor AuditCheckpoint, want error) {
		t.Helper()
		n, err := PruneBackups(ctx, dir, points, now, anchor, policy)
		if n != 0 || !errors.Is(err, want) {
			t.Fatalf("removed %d, err=%v want %v", n, err, want)
		}
		for _, p := range points {
			if _, err := os.Stat(p.Path(dir)); err != nil {
				t.Fatal(err)
			}
		}
	}
	reject(ctx, points, AuditGenesis(), ErrIntegrity)
	reject(ctx, points[:2], head, ErrIntegrity)
	reject(ctx, []BackupPoint{first, first, latest}, head, ErrIntegrity)
	reject(ctx, []BackupPoint{second, first, latest}, head, ErrIntegrity)
	for _, idx := range []int{0, 1, 2} {
		altered := slices.Clone(points)
		altered[idx].Receipt.SHA256 = string(make([]byte, 64))
		reject(ctx, altered, head, ErrIntegrity)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	reject(cancelled, points, head, context.Canceled)
	d, err := lockDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	reject(ctx, points, head, ErrBusy)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ArchiveBackup(ctx, dir, first.SavedAt); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err := RehearseBackup(ctx, dir, latest, AuditGenesis()); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if _, err := RehearseBackup(ctx, dir, first, head); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if err := os.WriteFile(second.Path(dir)+"-wal", []byte("unsealed"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(ctx, points, head, os.ErrExist)
}

func TestArchiveRetentionRejectsForkAndMixedSchema(t *testing.T) {
	ctx := t.Context()
	dir := archiveDir(t)
	s := create(t, filepath.Join(t.TempDir(), "live"))
	emit(t, s, "home", 1)
	original := archive(t, s, dir, 1)
	other := create(t, filepath.Join(t.TempDir(), "foreign"))
	emit(t, other, "home", 1)
	foreign := archive(t, other, dir, 2)
	fork, err := other.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	head, err := s.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	migrated := BackupPoint{SavedAt: foreign.SavedAt.Add(24 * time.Hour)}
	migrated.Receipt, err = MigrateCopy(ctx, original.Path(dir), migrated.Path(dir), original.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	if report, err := RehearseBackup(ctx, dir, migrated, head); err != nil || report.Schema != 3 {
		t.Fatal(report, err)
	}
	policy := BackupRetention{Keep: 1, MinAge: time.Hour, Limit: 1}
	for _, tc := range []struct {
		latest BackupPoint
		head   AuditCheckpoint
		want   error
	}{
		{foreign, fork, ErrIntegrity}, {migrated, head, ErrDiverged},
	} {
		n, err := PruneBackups(ctx, dir, []BackupPoint{original, tc.latest}, tc.latest.SavedAt, tc.head, policy)
		if n != 0 || !errors.Is(err, tc.want) {
			t.Fatal(n, err)
		}
	}
	if _, err := os.Stat(original.Path(dir)); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveRetentionRejectsCursorRollback(t *testing.T) {
	ctx := t.Context()
	s := create(t, filepath.Join(t.TempDir(), "live"))
	dir := archiveDir(t)
	e := emit(t, s, "home", 1)
	head, err := s.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately misdate a valid but stale snapshot. Acknowledgements
	// produce no new audit entry, so both files have the same head.
	stale := archive(t, s, dir, 4)
	if err := s.Acknowledge(ctx, e); err != nil {
		t.Fatal(err)
	}
	acked := archive(t, s, dir, 3)
	receiveEvent(t, s, subscriber("reader"), events.Position{ProfileID: "home"}, e, true)
	current := archive(t, s, dir, 2)
	policy := BackupRetention{Keep: 1, MinAge: time.Hour, Limit: 1}
	for _, pair := range [][]BackupPoint{{acked, stale}, {current, acked}} {
		n, err := PruneBackups(ctx, dir, pair, stale.SavedAt, head, policy)
		if n != 0 || !errors.Is(err, ErrDiverged) {
			t.Fatal(n, err)
		}
	}
}

func TestArchiveRetentionGuards(t *testing.T) {
	ctx := t.Context()
	live := archiveDir(t)
	s := create(t, filepath.Join(live, "live"))
	emit(t, s, "home", 1)
	head, err := s.NextAuditCheckpoint(ctx, AuditGenesis())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ArchiveBackup(ctx, live, at(1)); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	dir := archiveDir(t)
	one, two := archive(t, s, dir, 1), archive(t, s, dir, 2)
	points := []BackupPoint{one, two}
	for _, policy := range []BackupRetention{
		{0, time.Hour, 1}, {1, 0, 1}, {1, time.Hour, 0}, {1, time.Hour, MaxBatch + 1},
	} {
		if n, err := PruneBackups(ctx, dir, points, two.SavedAt, head, policy); n != 0 || !errors.Is(err, ErrIntegrity) {
			t.Fatal(n, err)
		}
	}
	policy := BackupRetention{Keep: 1, MinAge: time.Hour, Limit: 1}
	if n, err := PruneBackups(ctx, dir, points, one.SavedAt, head, policy); n != 0 || !errors.Is(err, ErrIntegrity) {
		t.Fatal(n, err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if n, err := PruneBackups(ctx, link, points, two.SavedAt, head, policy); n != 0 || !errors.Is(err, ErrIntegrity) {
		t.Fatal(n, err)
	}
	if err := os.Link(one.Path(dir), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if n, err := PruneBackups(ctx, dir, points, two.SavedAt, head, policy); n != 0 || !errors.Is(err, ErrIntegrity) {
		t.Fatal(n, err)
	}
	if _, err := os.Stat(one.Path(dir)); err != nil {
		t.Fatal(err)
	}
}
