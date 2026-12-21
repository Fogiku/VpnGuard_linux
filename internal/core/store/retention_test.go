package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vpnguard/contracts/events"
)

func TestRetentionRestore(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	s := create(t, filepath.Join(dir, "live"))
	want, _ := fillBacklog(t, s, MaxBatch+1)
	src, dst := filepath.Join(dir, "sealed"), filepath.Join(dir, "restored")
	receipt, err := s.Backup(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreCopy(ctx, src, dst, receipt); err != nil {
		t.Fatal(err)
	}
	checkRetentionRestore(t, reopen(t, dst), want)
}

func fillBacklog(t testing.TB, s *Store, n int) ([]Event, time.Duration) {
	t.Helper()
	want := make([]Event, n)
	var start time.Time
	for i := range want {
		if i == n-MaxBatch {
			start = time.Now()
		}
		want[i] = emit(t, s, "home", i+1)
	}
	return want, time.Since(start)
}

// Run with -bench BenchmarkRetentionRestore -benchtime=3x -benchmem.
// ns/op covers RestoreCopy + Open, including receipt, history and audit
// validation. Exclude fixture writes, backup and post-restore assertions.
// Use the normal small settingsN/targetN fixture without any dispatcher
// acknowledgements. Time the final MaxBatch writes and the first page read.
// Logical checkpoint and replay bytes exclude SQLite metadata and indexes.
func BenchmarkRetentionRestore(b *testing.B) {
	for _, n := range []int{128, 1024, 4096} {
		b.Run(fmt.Sprintf("commits=%d", n), func(b *testing.B) {
			ctx, dir := b.Context(), b.TempDir()
			s := create(b, filepath.Join(dir, "live"))
			want, writes := fillBacklog(b, s, n)
			status, err := s.Storage(ctx)
			if err != nil {
				b.Fatal(err)
			}
			var bodies, queue int64
			if err := s.db.QueryRowContext(ctx, `SELECT
    (SELECT sum(length(body)) FROM checkpoints),
    (SELECT sum(length(cast(event_id AS blob))+length(cast(payload AS blob))) FROM outbox)`).Scan(&bodies, &queue); err != nil {
				b.Fatal(err)
			}
			src, dst := filepath.Join(dir, "sealed"), filepath.Join(dir, "restored")
			receipt, err := s.Backup(ctx, src)
			if err != nil {
				b.Fatal(err)
			}
			if err := s.Close(); err != nil {
				b.Fatal(err)
			}
			var firstPage, subscriberRecovery time.Duration
			for b.Loop() {
				if err := RestoreCopy(ctx, src, dst, receipt); err != nil {
					b.Fatal(err)
				}
				db, err := Open(ctx, dst)
				b.StopTimer()
				if err != nil {
					b.Fatal(err)
				}
				batch, subscriber := checkRetentionRestore(b, db, want)
				firstPage += batch
				subscriberRecovery += subscriber
				if err := db.Close(); err != nil {
					b.Fatal(err)
				}
				if err := os.Remove(dst); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
			}
			b.ReportMetric(float64(writes.Nanoseconds())/MaxBatch, "write-ns/commit")
			b.ReportMetric(float64(bodies), "checkpoint-B")
			b.ReportMetric(float64(queue), "outbox-B")
			b.ReportMetric(float64(status.WALBytes), "wal-B")
			b.ReportMetric(float64(receipt.Bytes), "backup-B")
			b.ReportMetric(float64(firstPage.Nanoseconds())/float64(b.N), "batch-ns/op")
			b.ReportMetric(float64(subscriberRecovery.Nanoseconds())/float64(b.N), "subscriber-ns/op")
		})
	}
}

func checkRetentionRestore(t testing.TB, s *Store, want []Event) (time.Duration, time.Duration) {
	t.Helper()
	ctx := t.Context()
	last := want[len(want)-1]
	count(t, s, "SELECT count(*) FROM operations", len(want))
	count(t, s, "SELECT count(*) FROM outbox", len(want))
	start := time.Now()
	batch, err := s.PolicyBatch(ctx, "home", MaxBatch)
	elapsed := time.Since(start)
	if err != nil || batch.Cursor != 0 || batch.Watermark != last.Revision || !slices.Equal(batch.Events, want[:MaxBatch]) {
		t.Fatal(batch, err)
	}
	q := subscriber("archive")
	replay, err := s.CatchUpPolicy(ctx, "home", 0, q.Limits)
	if err != nil || replay.Reason != EventLimit || replay.Snapshot == nil || replay.Snapshot.EventID != last.ID || replay.Snapshot.Watermark != last.Revision {
		t.Fatal(replay, err)
	}
	if err := s.AcknowledgeSnapshot(ctx, *replay.Snapshot); err != nil {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM outbox", 0)
	// A slow subscriber can still resynchronize after dispatcher cleanup.
	start = time.Now()
	ok, err := s.DeliverNext(ctx, q, events.Position{ProfileID: "home"}, func(_ context.Context, d Delivery) (events.Position, error) {
		if d.Reason != EventLimit || d.Snapshot == nil || d.Position() != subscriberPosition(last) || string(d.Snapshot.Target) != fmt.Sprint("target", last.Revision) {
			t.Fatal(d)
		}
		return d.Position(), nil
	})
	subscriberElapsed := time.Since(start)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := s.DeliverNext(ctx, q, subscriberPosition(last), acknowledge); err != nil || ok {
		t.Fatal(ok, err)
	}
	// All pages of history must still be readable after both acknowledgements.
	for after := int64(0); after < last.Revision; {
		page, err := s.History(ctx, "home", after, MaxBatch)
		if err != nil || page.Watermark != last.Revision || int64(len(page.Entries)) != min(MaxBatch, last.Revision-after) {
			t.Fatal(after, len(page.Entries), page.Watermark, err)
		}
		for _, e := range page.Entries {
			after++
			if e.Revision != after || string(e.Candidate) != fmt.Sprint("settings", after) || string(e.Target) != fmt.Sprint("target", after) {
				t.Fatal(e)
			}
		}
	}
	return elapsed, subscriberElapsed
}
