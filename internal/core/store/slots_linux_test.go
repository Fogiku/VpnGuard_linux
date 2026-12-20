package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func TestFullDatabaseReopens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	event := emit(t, s, "other", 1)
	var pages, limit, pageSize int
	if err := s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	// Leave room for admission, then exhaust the remaining pages inside
	// the transaction to exercise SQLite's own rollback on SQLITE_FULL.
	if err := s.db.QueryRow("PRAGMA page_size").Scan(&pageSize); err != nil {
		t.Fatal(err)
	}
	pages += recoveryPages + 1
	if err := s.db.QueryRow("PRAGMA max_page_count=" + fmt.Sprint(pages)).Scan(&limit); err != nil || pages != limit {
		t.Fatal(limit, err)
	}
	if _, err := s.db.Exec(fmt.Sprintf(`CREATE TEMP TRIGGER allocate_on_admit BEFORE INSERT ON main.checkpoints
 BEGIN INSERT INTO revisions VALUES ('stress',0,'x','a',hex(zeroblob(%d)),'x'); END;`, (recoveryPages+2)*pageSize)); err != nil {
		t.Fatal(err)
	}
	q, p := inputs()
	q.Candidate = bytes.Repeat([]byte("x"), 64<<10)
	if _, ok, err := s.Admit(t.Context(), q, p); ok || err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatal(ok, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT count(*) FROM operations", 1)
	count(t, s, "SELECT count(*) FROM audit WHERE operation_id NOT IN (SELECT id FROM operations)", 0)
	if err := s.Acknowledge(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Admit(t.Context(), q, p); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestOfflineSwitchCrash(t *testing.T) {
	const name = "VPNGUARD_SLOT_TEST"
	ctx := t.Context()
	if dir := os.Getenv(name); dir != "" {
		err := selectSlot(ctx, dir, Original, Restored, func(a, b string) error {
			if os.Getenv("VPNGUARD_SLOT_POINT") == "after" {
				if err := os.Rename(a, b); err != nil {
					return err
				}
			}
			os.Exit(17)
			return nil
		})
		t.Fatal(err)
	}
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			s := create(t, filepath.Join(dir, string(Original)))
			e := emit(t, s, "other", 1)
			if err := s.Acknowledge(ctx, e); err != nil {
				t.Fatal(err)
			}
			emit(t, s, "other", 2)
			pending := accept(t, s)
			snapshot := filepath.Join(dir, "sealed")
			receipt, err := s.Backup(ctx, snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			if err = Select(ctx, dir, "", Original); err != nil {
				t.Fatal(err)
			}
			if err = RestoreCopy(ctx, snapshot, filepath.Join(dir, string(Restored)), receipt); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOfflineSwitchCrash$")
			cmd.Env = append(os.Environ(), name+"="+dir, "VPNGUARD_SLOT_POINT="+point)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 17 {
				t.Fatalf("%v %s", err, out)
			}
			want := Original
			if point == "after" {
				want = Restored
			}
			if actual, err := selected(dir); err != nil || actual != want {
				t.Fatal(actual, err)
			}
			check := func(s *Store) error {
				if err := Select(ctx, dir, Original, Restored); !errors.Is(err, ErrBusy) {
					t.Fatal(err)
				}
				r, err := s.Get(ctx, pending.ID)
				if err != nil || r.Phase != op.Accepted {
					t.Fatal(r, err)
				}
				b, err := s.PolicyBatch(ctx, "other", 3)
				if err != nil || b.Cursor != 1 || b.Watermark != 2 || len(b.Events) != 1 {
					t.Fatal(b, err)
				}
				count(t, s, "SELECT count(*) FROM reservations", 2)
				count(t, s, "SELECT count(*) FROM audit", 7)
				return nil
			}
			if err = WithActive(ctx, dir, check); err != nil {
				t.Fatal(err)
			}
			if want == Original {
				if err = Select(ctx, dir, Original, Restored); err != nil {
					t.Fatal(err)
				}
			}
			if err = Select(ctx, dir, Restored, Original); err != nil {
				t.Fatal(err)
			}
			if err = WithActive(ctx, dir, func(s *Store) error {
				if err := check(s); err != nil {
					return err
				}
				b, err := s.PolicyBatch(ctx, "other", 1)
				if err != nil {
					return err
				}
				return s.Acknowledge(ctx, b.Events[0])
			}); err != nil {
				t.Fatal(err)
			}
			if err = Select(ctx, dir, Original, Restored); !errors.Is(err, ErrDiverged) {
				t.Fatal(err)
			}
		})
	}
}

// Force allocation precisely when publishing the outbox entry. The temporary
// trigger is connection-local and cannot change the persistent schema.
func TestFullDuringPublication(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	r := accept(t, s)
	r = move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	_, err := s.db.Exec(`CREATE TEMP TRIGGER allocate_on_publish BEFORE INSERT ON main.outbox
 BEGIN INSERT INTO revisions VALUES ('stress',0,'x','a',hex(zeroblob(1048576)),'x'); END;`)
	if err != nil {
		t.Fatal(err)
	}
	var pages int
	if err = s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(fmt.Sprintf("PRAGMA max_page_count=%d", pages)); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return at(4) }
	if _, err = s.ResolvePending(ctx, r, fact(r, 3, r.Plan.Target)); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	count(t, s, "SELECT count(*) FROM applied", 0)
	count(t, s, "SELECT count(*) FROM revisions WHERE revision>0", 0)
	count(t, s, "SELECT count(*) FROM reservations", 2)
	count(t, s, "SELECT count(*) FROM audit", 2)
	count(t, s, "SELECT count(*) FROM outbox", 0)
	count(t, s, "SELECT watermark FROM streams WHERE stream='policy'", 0)
	prior, err := s.Get(ctx, r.ID)
	if err != nil || prior.Phase != op.Applying {
		t.Fatal(prior, err)
	}
	move(t, s, r.ID, op.Resolve, fact(r, 5, r.Plan.Target), 6, op.Committed)
	count(t, s, "SELECT count(*) FROM outbox", 1)
}

func TestSelectionDoesNotFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := create(t, filepath.Join(dir, string(Original)))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"", "garbage", "restored.db"} {
		if marker != "" {
			if err := os.WriteFile(filepath.Join(dir, "active"), []byte(marker), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := WithActive(t.Context(), dir, func(*Store) error { t.Fatal("unexpected fallback"); return nil }); err == nil {
			t.Fatal(marker)
		}
	}
}
