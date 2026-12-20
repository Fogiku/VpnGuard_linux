package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	op "vpnguard/internal/core/operation"
)

type fixture struct {
	source             string
	receipt            Receipt
	checksum           [32]byte
	committed, pending op.Record
}

func seedMigration(t *testing.T, dir string) fixture {
	t.Helper()
	s := create(t, filepath.Join(dir, "live.db"))
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	committed := move(t, s, r.ID, op.Resolve, fact(r, 3, r.Plan.Target), 4, op.Committed)
	q, p := inputs()
	q.Scope = "other"
	second, created, err := s.Admit(t.Context(), q, p)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	move(t, s, second.ID, op.Claim, op.Evidence{}, 5, op.Applying)
	pending := move(t, s, second.ID, op.Resolve, op.Evidence{}, 6, op.Recovery)
	path := filepath.Join(dir, "sealed v2.db")
	receipt, err := s.Backup(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{path, receipt, sha256.Sum256(b), committed, pending}
}

func (f fixture) check(t *testing.T, path string, version int) {
	t.Helper()
	s := reopen(t, path)
	defer s.Close()
	count(t, s, "PRAGMA user_version", version)
	count(t, s, "SELECT count(*) FROM sqlite_schema WHERE name='pending_by_id'", version-2)
	for _, want := range []op.Record{f.committed, f.pending} {
		got, err := s.Get(t.Context(), want.ID)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("checkpoint %s changed: %v", want.ID, err)
		}
		replay, created, err := s.Admit(t.Context(), want.Request, want.Plan)
		if err != nil || created || replay.ID != want.ID {
			t.Fatal("changed replay", err)
		}
	}
	ids, err := s.Pending(t.Context(), "")
	if err != nil || !slices.Equal(ids, []string{f.pending.ID}) {
		t.Fatal(ids, err)
	}
	count(t, s, "SELECT count(*) FROM reservations", 2)
	count(t, s, "SELECT count(*) FROM audit", 6)
	count(t, s, "SELECT revision FROM applied", 1)
	count(t, s, "SELECT watermark FROM streams WHERE stream='policy'", 1)
	count(t, s, "SELECT sequence FROM outbox", 1)
	var event string
	if err := s.db.QueryRow("SELECT operation_id FROM outbox").Scan(&event); err != nil || event != f.committed.ID {
		t.Fatal(event, err)
	}
	b, err := os.ReadFile(f.source)
	if err != nil || sha256.Sum256(b) != f.checksum {
		t.Fatal("source changed", err)
	}
}

func TestMigrateSealedCopy(t *testing.T) {
	dir := t.TempDir()
	f := seedMigration(t, dir)
	target := filepath.Join(dir, "v3.db")
	receipt, err := MigrateCopy(t.Context(), f.source, target, f.receipt)
	if err != nil || receipt == f.receipt {
		t.Fatal(receipt, err)
	}
	// Validate both restore paths, without opening either sealed file for writing.
	for _, tc := range []struct {
		source, dst string
		receipt     Receipt
		version     int
	}{
		{target, "forward.db", receipt, 3}, {f.source, "rollback.db", f.receipt, 2},
	} {
		path := filepath.Join(dir, tc.dst)
		if err = RestoreCopy(t.Context(), tc.source, path, tc.receipt); err != nil {
			t.Fatal(err)
		}
		f.check(t, path, tc.version)
		if tc.version == 3 {
			s := reopen(t, path)
			var a, b, c int
			var detail string
			if err = s.db.QueryRow("EXPLAIN QUERY PLAN "+pendingSQL, "").Scan(&a, &b, &c, &detail); err != nil || !strings.Contains(detail, "pending_by_id") {
				t.Fatal(detail, err)
			}
			move(t, s, f.pending.ID, op.Resolve, fact(f.pending, 11, f.pending.Plan.Previous), 12, op.Compensated)
			count(t, s, "SELECT count(*) FROM reservations", 0)
		}
	}
	if _, err = MigrateCopy(t.Context(), target, filepath.Join(dir, "again"), receipt); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if _, err = MigrateCopy(t.Context(), f.source, target, f.receipt); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err = MigrateCopy(t.Context(), f.source, f.source, f.receipt); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
}

func TestMigrationRejectsInvalidSource(t *testing.T) {
	dir := t.TempDir()
	f := seedMigration(t, dir)
	dst := filepath.Join(dir, "never.db")
	bad := f.receipt
	bad.Bytes++
	if _, err := MigrateCopy(t.Context(), f.source, dst, bad); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := MigrateCopy(ctx, f.source, dst, f.receipt); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	s := create(t, filepath.Join(dir, "unsupported.db"))
	if _, err := s.db.Exec("PRAGMA user_version=99"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup(t.Context(), dst); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if paths, err := filepath.Glob(filepath.Join(dir, ".core-migration-*")); err != nil || len(paths) != 0 {
		t.Fatal(paths, err)
	}
}

func TestMigrationCrash(t *testing.T) {
	if step := os.Getenv("VPNGUARD_TEST_MIGRATION_STEP"); step != "" {
		s := reopen(t, os.Getenv("VPNGUARD_TEST_MIGRATION_COPY"))
		tx, err := s.db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = applyV3(t.Context(), tx); err != nil {
			t.Fatal(err)
		}
		if step == "after" {
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		os.Exit(17)
	}
	dir := t.TempDir()
	f := seedMigration(t, dir)
	for _, step := range []string{"before", "after"} {
		t.Run(step, func(t *testing.T) {
			path := filepath.Join(dir, step+".db")
			if err := RestoreCopy(t.Context(), f.source, path, f.receipt); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMigrationCrash$")
			cmd.Env = append(os.Environ(), "VPNGUARD_TEST_MIGRATION_STEP="+step, "VPNGUARD_TEST_MIGRATION_COPY="+path)
			output, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 17 {
				t.Fatalf("child: %v %s", err, output)
			}
			version := 2
			if step == "after" {
				version = 3
			}
			f.check(t, path, version)
		})
	}
}
