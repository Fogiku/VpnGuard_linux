package store

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestUpdateSnapshotBetweenDeadlines(t *testing.T) {
	ctx := t.Context()
	s, b := testBackupSchedule(t)
	start := at(10)
	if _, err := b.Snapshot(ctx, s, start); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	initial, err := b.Initialize(ctx, s, start)
	if err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{start.Add(-1), start} {
		if _, err := b.Snapshot(ctx, s, now); !errors.Is(err, ErrIntegrity) {
			t.Fatal(err)
		}
	}
	emit(t, s, "home", 2)
	now := start.Add(time.Minute)
	forced, err := b.Snapshot(ctx, s, now)
	if err != nil || !forced.Created || forced.Removed != 0 || !forced.Next.Equal(now.Add(b.Interval)) ||
		forced.Latest.Receipt == initial.Latest.Receipt {
		t.Fatal(forced, err)
	}
	due, err := b.RunDue(ctx, s, initial.Next)
	if err != nil || due.Created || due.Latest != forced.Latest {
		t.Fatal(due, err)
	}
}

func TestUpdateSnapshotFullCatalog(t *testing.T) {
	ctx := t.Context()
	s, b := testBackupSchedule(t)
	start := at(10)
	initial, err := b.Initialize(ctx, s, start)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a burst of protected points without running dozens of
	// identical integrity checks on each architecture.
	d, err := lockArchive(b.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	c, err := b.read(d)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(initial.Latest.Path(b.Archive))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < MaxBatch; i++ {
		p := initial.Latest
		p.SavedAt = p.SavedAt.Add(time.Duration(i))
		if err := os.WriteFile(p.Path(b.Archive), data, 0600); err != nil {
			t.Fatal(err)
		}
		c.Points = append(c.Points, p)
	}
	if err := errors.Join(c.save(ctx, d), d.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Snapshot(ctx, s, start.Add(time.Minute)); !errors.Is(err, ErrStoragePressure) {
		t.Fatal(err)
	}
	files, err := os.ReadDir(b.Archive)
	if err != nil || len(files) != MaxBatch {
		t.Fatal(len(files), err)
	}
}
