package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testBackupSchedule(t *testing.T) (*Store, BackupSchedule) {
	t.Helper()
	s := create(t, filepath.Join(t.TempDir(), "live.db"))
	emit(t, s, "home", 1)
	b := BackupSchedule{Archive: archiveDir(t), Catalog: archiveDir(t), Receiver: testReceiver(t), Interval: time.Hour, Retention: BackupRetention{Keep: 2, MinAge: 2 * time.Hour, Limit: 1}}
	if _, err := b.Receiver.Enroll(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	return s, b
}

func TestBackupScheduleRestart(t *testing.T) {
	ctx := t.Context()
	s, b := testBackupSchedule(t)
	now := at(20)
	if _, err := b.RunDue(ctx, s, now); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	initial, err := b.Initialize(ctx, s, now)
	if err != nil || !initial.Created || !initial.Next.Equal(now.Add(b.Interval)) {
		t.Fatal(initial, err)
	}
	if _, err := b.Initialize(ctx, s, now); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = b.Receiver.Open(ctx, s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := b.RunDue(ctx, s, now.Add(-time.Nanosecond)); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if result, err := b.RunDue(ctx, s, initial.Next.Add(-time.Nanosecond)); err != nil || result.Created || result.Latest != initial.Latest {
		t.Fatal(result, err)
	}
	emit(t, s, "home", 2)
	next, err := b.RunDue(ctx, s, initial.Next)
	if err != nil || !next.Created || next.Removed != 0 {
		t.Fatal(next, err)
	}
	// A late worker creates only a current recovery point.
	late := next.Next.Add(7 * time.Hour)
	final, err := b.RunDue(ctx, s, late)
	if err != nil || !final.Created || final.Removed != 1 || final.Latest.SavedAt != late || !final.Next.Equal(late.Add(b.Interval)) {
		t.Fatal(final, err)
	}
	if _, err := os.Stat(initial.Latest.Path(b.Archive)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(b.Archive); err != nil || len(entries) != 2 {
		t.Fatal(entries, err)
	}
	if result, err := b.RunDue(ctx, s, late); err != nil || result.Created || result.Latest != final.Latest {
		t.Fatal(result, err)
	}
	path := filepath.Join(t.TempDir(), "restored.db")
	clone, point, err := b.RestoreLatest(ctx, path)
	if err != nil || point != final.Latest {
		t.Fatal(point, err)
	}
	defer clone.Close()
	count(t, clone, "SELECT count(*) FROM operations", 2)
	if _, _, err := b.RestoreLatest(ctx, path); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
}

func TestBackupScheduleRejectsStaleAndDamagedState(t *testing.T) {
	ctx := t.Context()
	for _, problem := range []string{"later audit", "missing snapshot", "changed installation", "catalog corruption", "catalog missing"} {
		t.Run(problem, func(t *testing.T) {
			s, b := testBackupSchedule(t)
			run, err := b.Initialize(ctx, s, at(10))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(b.Catalog, scheduleFile)
			switch problem {
			case "later audit":
				head, err := b.Receiver.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				emit(t, s, "home", 2)
				if _, err = b.Receiver.Publish(ctx, s, head); err != nil {
					t.Fatal(err)
				}
			case "missing snapshot":
				if err = os.Rename(run.Latest.Path(b.Archive), filepath.Join(b.Archive, "unlisted")); err != nil {
					t.Fatal(err)
				}
			case "changed installation":
				b.Receiver.Installation = "other"
			case "catalog corruption":
				if err = os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "catalog missing":
				if err = os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
			}
			if clone, _, err := b.RestoreLatest(ctx, filepath.Join(t.TempDir(), "restored.db")); err == nil || clone != nil {
				t.Fatal(clone, err)
			}
			if problem != "later audit" && problem != "missing snapshot" {
				if run, err := b.RunDue(ctx, s, run.Next); err == nil || run.Created {
					t.Fatal(run, err)
				}
			}
		})
	}
}

func TestBackupScheduleGuards(t *testing.T) {
	ctx := t.Context()
	s, b := testBackupSchedule(t)
	for _, modify := range []func(*BackupSchedule){
		func(s *BackupSchedule) { s.Interval = 0 },
		func(s *BackupSchedule) { s.Retention.Keep = MaxBatch },
		func(s *BackupSchedule) { s.Retention.MinAge = s.Interval * MaxBatch },
		func(s *BackupSchedule) { s.Catalog = s.Archive },
		func(s *BackupSchedule) { s.Receiver.Directory = s.Catalog },
	} {
		bad := b
		modify(&bad)
		if _, err := bad.Initialize(ctx, s, at(10)); !errors.Is(err, ErrIntegrity) {
			t.Fatal(err)
		}
	}
	d, err := lockArchive(b.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Initialize(ctx, s, at(10)); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	run, err := b.Initialize(ctx, s, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s.available = func(string) (int64, error) { return 0, nil }
	if res, err := b.RunDue(ctx, s, run.Next); !errors.Is(err, ErrStoragePressure) || res.Created || res.Latest != run.Latest {
		t.Fatal(res, err)
	}
	s.available = availableBytes
	if res, err := b.RunDue(ctx, s, run.Next); err != nil || !res.Created {
		t.Fatal(res, err)
	}
}

func TestBackupScheduleRunCancellation(t *testing.T) {
	s, b := testBackupSchedule(t)
	if _, err := b.Initialize(t.Context(), s, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := b.Run(ctx, s); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestBackupPreflightRejectsRegressedCursor(t *testing.T) {
	s, b := testBackupSchedule(t)
	ctx := t.Context()
	at := time.Now().UTC()
	initial, err := b.Initialize(ctx, s, at)
	if err != nil {
		t.Fatal(err)
	}
	stale, _, err := b.RestoreLatest(ctx, filepath.Join(t.TempDir(), "stale.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Close()
	batch, err := s.PolicyBatch(ctx, "home", 1)
	if err != nil || len(batch.Events) != 1 {
		t.Fatal(batch, err)
	}
	if err := s.Acknowledge(ctx, batch.Events[0]); err != nil {
		t.Fatal(err)
	}
	next, err := b.RunDue(ctx, s, initial.Next)
	if err != nil || !next.Created {
		t.Fatal(next, err)
	}
	// No command followed the ACK. Both copies have the same valid audit
	// head, but only the live one carries the confirmed subscriber position.
	if err = b.VerifyLive(ctx, stale, initial.Next); !errors.Is(err, ErrDiverged) {
		t.Fatal(err)
	}
	if err = b.VerifyLive(ctx, s, initial.Next); err != nil {
		t.Fatal(err)
	}
	if err = b.VerifyLive(ctx, s, at); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if err = os.Rename(next.Latest.Path(b.Archive), filepath.Join(b.Archive, "lost")); err != nil {
		t.Fatal(err)
	}
	if err = b.VerifyLive(ctx, s, initial.Next); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
