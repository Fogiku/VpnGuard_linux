package store

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/events"
	op "vpnguard/internal/core/operation"
)

var cleanPhase = flag.String("clean-phase", "", "isolated source or restore phase for TestCleanRestore")

// The ordinary test runs two independent processes. CI also runs each
// phase under its own initially empty root using check_clean_restore.sh.
func TestCleanRestore(t *testing.T) {
	phase := *cleanPhase
	if strings.HasPrefix(phase, "chroot-") {
		cwd, err := os.Getwd()
		if err != nil || cwd != "/" || os.Getuid() == 0 || os.Geteuid() == 0 {
			t.Fatal("requires a non-root isolated process", cwd, err)
		}
		for _, hidden := range []string{"/proc", "/dev", "/etc", "/workspace"} {
			if _, err := os.Lstat(hidden); !os.IsNotExist(err) {
				t.Fatal("unexpected host path", hidden, err)
			}
		}
		phase = strings.TrimPrefix(phase, "chroot-")
	}
	schedule := BackupSchedule{Archive: "archive", Catalog: "catalog", Receiver: AuditReceiver{Directory: "audit", Installation: "rehearsal"}, Interval: time.Hour, Retention: BackupRetention{Keep: 2, MinAge: time.Hour, Limit: 1}}
	switch phase {
	case "source":
		produceCleanBackup(t, schedule)
	case "restore":
		restoreCleanBackup(t, schedule)
	case "":
		source, dest := t.TempDir(), t.TempDir()
		run := func(dir, phase string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCleanRestore$", "-test.v", "-clean-phase="+phase)
			cmd.Dir = dir
			cmd.Env = []string{"TMPDIR=" + dir, "GOMAXPROCS=2"}
			data, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(data), "--- PASS: TestCleanRestore ") {
				t.Fatalf("%v\n%s", err, data)
			}
			t.Logf("%s", data)
		}
		run(source, "source")
		for _, name := range []string{"archive", "catalog", "audit"} {
			from, to := filepath.Join(source, name), filepath.Join(dest, name)
			entries, err := os.ReadDir(from)
			if err != nil || len(entries) != 1 {
				t.Fatal(entries, err)
			}
			if err := os.Mkdir(to, 0700); err != nil {
				t.Fatal(err)
			}
			file := entries[0].Name()
			data, err := os.ReadFile(filepath.Join(from, file))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(to, file), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		run(dest, "restore")
	default:
		t.Fatal("unknown recovery phase")
	}
}

func cleanRequest(scope string, n int) (op.Request, op.Plan) {
	q, p := inputs()
	q.Scope, q.Token, q.Base = scope, fmt.Sprint(n), int64(n-1)
	q.Candidate = []byte(fmt.Sprint("settings", n))
	q.Deadline = time.Now().UTC().Add(10 * time.Minute)
	p.Generation = int64(n)
	p.Resources = []string{scope}
	if n > 1 {
		p.Previous = []byte(fmt.Sprint("target", n-1))
	}
	p.Target = []byte(fmt.Sprint("target", n))
	return q, p
}

// Simulate a fresh read from the isolated executor. No permission to
// reapply the operation is inferred from finding an interrupted record.
func confirmCleanTarget(t *testing.T, s *Store, r op.Record) op.Record {
	t.Helper()
	evidence := fact(r, 0, r.Plan.Target)
	evidence.Recorded = time.Now().UTC()
	evidence.Expires = evidence.Recorded.Add(time.Minute)
	result, err := s.ResolvePending(t.Context(), r, evidence)
	if err != nil || result.Phase != op.Committed {
		t.Fatal(result.Phase, err)
	}
	return result
}

func produceCleanBackup(t *testing.T, b BackupSchedule) {
	ctx := t.Context()
	for _, dir := range []string{"live", b.Archive, b.Catalog, b.Receiver.Directory} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Create(ctx, "live/core.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, scope := range []string{"home", "other"} {
		if err := s.InitScope(ctx, scope, []byte("old")); err != nil {
			t.Fatal(err)
		}
	}
	claim := func(scope string, n int) op.Record {
		q, p := cleanRequest(scope, n)
		record, created, err := s.Admit(ctx, q, p)
		if err != nil || !created {
			t.Fatal(created, err)
		}
		r, err := s.Advance(ctx, record.ID, op.Claim, op.Evidence{})
		if err != nil || r.Phase != op.Applying {
			t.Fatal(r.Phase, err)
		}
		return r
	}
	first := confirmCleanTarget(t, s, claim("home", 1))
	event := Event{first.ID, "home", 1}
	receiveEvent(t, s, subscriber("reader"), events.Position{ProfileID: "home"}, event, true)
	if err := s.Acknowledge(ctx, event); err != nil {
		t.Fatal(err)
	}
	last := confirmCleanTarget(t, s, claim("home", 2))
	claim("other", 1)
	if _, err = b.Receiver.Enroll(ctx, s); err != nil {
		t.Fatal(err)
	}
	run, err := b.Initialize(ctx, s, time.Now())
	if err != nil || !run.Created {
		t.Fatal(run, err)
	}
	// This commit is after the backup cut and not externally attested.
	// Advancing the external checkpoint would instead forbid this restore.
	confirmCleanTarget(t, s, claim("home", 3))
	count(t, s, "SELECT watermark FROM streams WHERE stream='policy'", 3)
	outage := time.Now()
	if !outage.Before(run.Next) {
		t.Fatal("missed the scheduled interval")
	}
	t.Logf("SQLITE_RPO snapshot_age_us=%d last_commit_age_us=%d source_commits=3 bytes=%d", outage.Sub(run.Latest.SavedAt).Microseconds(), outage.Sub(last.Updated).Microseconds(), run.Latest.Receipt.Bytes)
}

func restoreCleanBackup(t *testing.T, b BackupSchedule) {
	ctx := t.Context()
	if _, err := os.Lstat("live"); !os.IsNotExist(err) {
		t.Fatal("source visible", err)
	}
	start := time.Now()
	if err := os.Mkdir("recovered", 0700); err != nil {
		t.Fatal(err)
	}
	s, _, err := b.RestoreLatest(ctx, "recovered/core.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	opened := time.Since(start)
	count(t, s, "SELECT watermark FROM streams WHERE stream='policy'", 2)
	count(t, s, "SELECT count(*) FROM audit", 8)
	count(t, s, "SELECT count(*) FROM reservations", 1)
	page, err := s.History(ctx, "home", 0, MaxBatch)
	if err != nil || len(page.Entries) != 2 || string(page.Entries[1].Target) != "target2" {
		t.Fatal(page, err)
	}
	lookup := func(scope string, n int, want bool) op.Record {
		q, _ := cleanRequest(scope, n)
		r, ok, err := s.Lookup(ctx, q)
		if err != nil || ok != want {
			t.Fatal(n, ok, err)
		}
		return r
	}
	first, second := lookup("home", 1, true), lookup("home", 2, true)
	lookup("home", 3, false)
	batch, err := s.PolicyBatch(ctx, "home", MaxBatch)
	if err != nil || batch.Cursor != 1 || len(batch.Events) != 1 || batch.Events[0].ID != second.ID {
		t.Fatal(batch, err)
	}
	count(t, s, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:reader'", 1)
	pending := lookup("other", 1, true)
	if pending.Phase != op.Applying {
		t.Fatal(pending.Phase)
	}
	confirmCleanTarget(t, s, pending)
	if got, created, err := s.Admit(ctx, pending.Request, pending.Plan); err != nil || created || got.ID != pending.ID || got.Phase != op.Committed {
		t.Fatal(got.ID, created, err)
	}
	count(t, s, "SELECT count(*) FROM reservations", 0)
	// Cross-machine transfer can outlast the replay window. Freeze just
	// the delivery clock so the assertion and reader use the same instant.
	q := subscriber("reader")
	at := s.now()
	s.now = func() time.Time { return at }
	after := subscriberPosition(Event{first.ID, "home", 1})
	if second.Updated.After(at) || second.Updated.Before(at.Add(-q.Limits.MaxAge)) {
		receiveRecoveredSnapshot(t, s, q, after, second)
	} else {
		receiveEvent(t, s, q, after, batch.Events[0], true)
	}
	count(t, s, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:reader'", 2)
	// Also exercise a delayed receiver on fast runners, with no sleeps
	// or changes to the original subscription limit.
	at = second.Updated.Add(2 * q.Limits.MaxAge)
	receiveRecoveredSnapshot(t, s, subscriber("late"), events.Position{ProfileID: "home"}, second)
	count(t, s, "SELECT watermark FROM streams WHERE stream='subscriber.policy:home:late'", 2)
	t.Logf("SQLITE_RTO audited_open_us=%d ready_us=%d restored_commits=2 lost_commits=1 resolved_pending=1", opened.Microseconds(), time.Since(start).Microseconds())
}

func receiveRecoveredSnapshot(t *testing.T, s *Store, q Subscription, after events.Position, second op.Record) {
	t.Helper()
	want := events.Position{ProfileID: "home", Sequence: 2, EventID: second.ID}
	ok, err := s.DeliverNext(t.Context(), q, after, func(_ context.Context, d Delivery) (events.Position, error) {
		if d.Event != nil || d.Reason != AgeLimit || d.Snapshot == nil || d.Position() != want ||
			d.Snapshot.Generation != second.Plan.Generation || !d.Snapshot.CommittedAt.Equal(second.Updated) ||
			string(d.Snapshot.Target) != "target2" || string(d.Snapshot.Candidate) != "settings2" {
			t.Fatal("unexpected restored snapshot", q.Consumer, d.Reason, d.Position())
		}
		return want, nil
	})
	if err != nil || !ok {
		t.Fatal("snapshot acknowledgement", err)
	}
	t.Logf("restored %s from snapshot at sequence %d after replay window", q.Consumer, want.Sequence)
}
