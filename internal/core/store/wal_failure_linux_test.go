package store

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

const interruptedWALBytes = 4096

// Exercise a short WAL write without consuming filesystem space. The soft
// limit and SIGXFSZ disposition are process-wide, so isolate them in a child.
func TestWALFileLimitRecovery(t *testing.T) {
	const flag = "VPNGUARD_WAL_LIMIT_CHILD"
	if os.Getenv(flag) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWALFileLimitRecovery$", "-test.v")
		cmd.Env = append(os.Environ(), flag+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}
	exerciseFailedWAL(t, t.TempDir(), func() func() {
		signal.Ignore(syscall.SIGXFSZ)
		var orig syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &orig); err != nil {
			t.Fatal(err)
		}
		limit := orig
		limit.Cur = interruptedWALBytes
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &orig); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// Complete an already claimed operation, which is allowed to use the
// recovery reserve. Start with an empty WAL so no existing frames can be
// reused. Interrupt its first frame, then release the pressure and reopen.
func exerciseFailedWAL(t *testing.T, dir string, restrict func() func()) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(dir, "core.db")
	s := create(t, path)
	count(t, s, "PRAGMA page_size", interruptedWALBytes)
	earlier := emit(t, s, "other", 1)
	pending := accept(t, s)
	pending = move(t, s, pending.ID, op.Claim, op.Evidence{}, 5, op.Applying)
	if c, err := s.Checkpoint(ctx, true); err != nil || c.Busy {
		t.Fatal(c, err)
	}
	wal := path + "-wal"
	if info, err := os.Stat(wal); err != nil || info.Size() != 0 {
		t.Fatal(info, err)
	}
	s.now = func() time.Time { return at(7) }
	release := restrict()
	_, err := s.ResolvePending(ctx, pending, fact(pending, 6, pending.Plan.Target))
	release()
	if err == nil || !(strings.Contains(err.Error(), "disk I/O error") || strings.Contains(err.Error(), "database or disk is full")) {
		t.Fatal("expected WAL write failure", err)
	}
	info, statErr := os.Stat(wal)
	if statErr != nil || info.Size() != interruptedWALBytes {
		t.Fatal("expected interrupted first WAL frame", info, statErr, err)
	}
	t.Logf("WAL write failed at %d bytes: %v", info.Size(), err)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	got, err := s.Get(ctx, pending.ID)
	if err != nil || !reflect.DeepEqual(got, pending) {
		t.Fatal(got, err)
	}
	count(t, s, "SELECT count(*) FROM reservations", 2)
	count(t, s, "SELECT count(*) FROM audit", 5)
	count(t, s, "SELECT count(*) FROM revisions WHERE revision>0", 1)
	count(t, s, "SELECT count(*) FROM applied", 1)
	count(t, s, "SELECT count(*) FROM outbox", 1)
	count(t, s, "SELECT watermark FROM streams WHERE stream='policy'", 1)

	backup, clone := filepath.Join(dir, "backup.db"), filepath.Join(dir, "clone.db")
	receipt, err := s.Backup(ctx, backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreCopy(ctx, backup, clone, receipt); err != nil {
		t.Fatal(err)
	}
	// Exercise the clone first, then recover the live file independently.
	for _, recovered := range []*Store{reopen(t, clone), s} {
		count(t, s, "SELECT count(*) FROM outbox", 1)
		if ids, err := recovered.Pending(ctx, ""); err != nil || !slices.Equal(ids, []string{pending.ID}) {
			t.Fatal(ids, err)
		}
		r, err := recovered.ResolvePending(ctx, pending, fact(pending, 9, pending.Plan.Target))
		if err != nil || r.Phase != op.Committed {
			t.Fatal(r, err)
		}
		if replay, created, err := recovered.Admit(ctx, pending.Request, pending.Plan); err != nil || created || replay.ID != pending.ID || replay.Phase != op.Committed {
			t.Fatal(replay, created, err)
		}
		count(t, recovered, "SELECT count(*) FROM reservations", 0)
		count(t, recovered, "SELECT count(*) FROM audit", 6)
		count(t, recovered, "SELECT count(*) FROM outbox", 2)
		for _, event := range []Event{earlier, {pending.ID, "home", 1}} {
			b, err := recovered.PolicyBatch(ctx, event.Scope, MaxBatch)
			if err != nil || b.Cursor != 0 || b.Watermark != 1 || !slices.Equal(b.Events, []Event{event}) {
				t.Fatal(b, err)
			}
		}
	}
}
