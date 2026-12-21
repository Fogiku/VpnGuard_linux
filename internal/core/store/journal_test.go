package store

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func at(n int) time.Time { return time.Unix(int64(100+n), 0).UTC() }
func inputs() (op.Request, op.Plan) {
	return op.Request{Key: op.Key{Actor: "admin", Scope: "home", Token: "one"}, Candidate: []byte("config"), Deadline: at(40)},
		op.Plan{Generation: 1, Epoch: 3, Previous: []byte("old"), Target: []byte("new"), Resources: []string{"shared", "private"}}
}

func create(t testing.TB, path string) *Store {
	t.Helper()
	s, err := Create(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.now = func() time.Time { return at(1) }
	for _, scope := range []string{"home", "other"} {
		if err = s.InitScope(t.Context(), scope, []byte("old")); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func reopen(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.now = func() time.Time { return at(10) }
	return s
}

func accept(t *testing.T, s *Store) op.Record {
	t.Helper()
	q, p := inputs()
	r, created, err := s.Admit(t.Context(), q, p)
	if err != nil || !created || r.Phase != op.Accepted {
		t.Fatal(created, r.Phase, err)
	}
	return r
}

func fact(r op.Record, n int, observed []byte) op.Evidence {
	return op.Evidence{ID: r.ID, Generation: r.Plan.Generation, Epoch: r.Plan.Epoch, Digest: op.Digest(observed),
		Recorded: at(n), Expires: at(n + 10), Fenced: true, Verified: true}
}

func move(t testing.TB, s *Store, id string, a op.Action, f op.Evidence, n int, want op.Phase) op.Record {
	t.Helper()
	s.now = func() time.Time { return at(n) }
	r, err := s.Advance(t.Context(), id, a, f)
	if err != nil || r.Phase != want {
		t.Fatalf("action %d want %s, got %s err %v", a, want, r.Phase, err)
	}
	return r
}
func count(t testing.TB, s *Store, query string, want int) {
	t.Helper()
	var n int
	if err := s.db.QueryRow(query).Scan(&n); err != nil || n != want {
		t.Fatalf("%s got %d want %d err %v", query, n, want, err)
	}
}

func TestAdmission(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	r := accept(t, s)
	q, p := inputs()
	q.Deadline = at(100)
	s.now = func() time.Time { return at(50) }
	replay, created, err := s.Admit(t.Context(), q, op.Plan{})
	if err != nil || created || replay.ID != r.ID || !replay.Request.Deadline.Equal(at(40)) {
		t.Fatal(replay, err)
	}
	if _, err := s.Advance(t.Context(), r.ID, op.Claim, op.Evidence{}); err != op.ErrExpired {
		t.Fatal(err)
	}
	q.Candidate = []byte("changed")
	if _, _, err = s.Admit(t.Context(), q, p); err != op.ErrConflict {
		t.Fatal(err)
	}
	q.Actor = "other"
	p.Generation++
	if _, _, err = s.Admit(t.Context(), q, p); err != op.ErrConflict {
		t.Fatal(err)
	}
	q.Scope = "other"
	p.Resources = []string{"aaa", "shared"}
	if _, _, err = s.Admit(t.Context(), q, p); err != op.ErrConflict {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM operations", 1)
	count(t, s, "SELECT count(*) FROM reservations", 2)
	p.Resources = []string{"aaa"}
	if _, ok, err := s.Admit(t.Context(), q, p); err != nil || !ok {
		t.Fatal(err)
	}
	count(t, s, "SELECT count(*) FROM reservations", 3)
}

func TestAdmissionAfterCompensation(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	q, p := inputs()
	p.Generation = 5
	r, ok, err := s.Admit(t.Context(), q, p)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	q.Token, p.Generation = "next", 7
	if _, _, err := s.Admit(t.Context(), q, p); err != op.ErrConflict {
		t.Fatal("higher generation while pending", err)
	}
	move(t, s, r.ID, op.Cancel, op.Evidence{}, 2, op.Compensated)
	// No revision was published, but the generation cannot be reused.
	for _, generation := range []int64{4, 5} {
		p.Generation = generation
		if _, _, err := s.Admit(t.Context(), q, p); err != op.ErrConflict {
			t.Fatal("stale generation", p.Generation, err)
		}
	}
	p.Generation = 7
	if _, ok, err := s.Admit(t.Context(), q, p); err != nil || !ok {
		t.Fatal("next generation", ok, err)
	}
}

func TestTwoWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	first := create(t, path)
	second := reopen(t, path)
	second.now = first.now
	type result struct {
		id      string
		created bool
		err     error
	}
	results := make(chan result, 8)
	begin := make(chan struct{})
	for i := range cap(results) {
		go func(s *Store) {
			<-begin
			q, p := inputs()
			r, created, err := s.Admit(t.Context(), q, p)
			if err == nil {
				_, err = s.Advance(t.Context(), r.ID, op.Claim, op.Evidence{})
			}
			results <- result{r.ID, created, err}
		}([]*Store{first, second}[i%2])
	}
	close(begin)
	var id string
	var admissions, claims int
	for range cap(results) {
		r := <-results
		if id == "" {
			id = r.id
		}
		if r.created {
			admissions++
		}
		if r.err == nil {
			claims++
		}
		if r.id != id || r.err != nil && !errors.Is(r.err, op.ErrConflict) {
			t.Errorf("writer %v", r)
		}
	}
	if admissions != 1 || claims != 1 {
		t.Fatalf("admitted %d claimed %d", admissions, claims)
	}
}

func TestAtomicPublication(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "core.db"))
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	move(t, s, r.ID, op.Verify, op.Evidence{}, 3, op.Verifying)
	if _, err := s.db.Exec("CREATE TRIGGER broken BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'broken'); END"); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return at(5) }
	if _, err := s.Advance(t.Context(), r.ID, op.Resolve, fact(r, 4, r.Plan.Target)); err == nil {
		t.Fatal("committed despite fault")
	}
	prior, err := s.Get(t.Context(), r.ID)
	if err != nil || prior.Phase != op.Verifying {
		t.Fatal(prior, err)
	}
	count(t, s, "SELECT count(*) FROM reservations", 2)
	count(t, s, "SELECT count(*) FROM applied", 0)
	count(t, s, "SELECT count(*) FROM revisions WHERE revision>0", 0)
	count(t, s, "SELECT watermark FROM streams", 0)
	if _, err = s.db.Exec("DROP TRIGGER broken"); err != nil {
		t.Fatal(err)
	}
	move(t, s, r.ID, op.Resolve, fact(r, 5, r.Plan.Target), 6, op.Committed)
	move(t, s, r.ID, op.Resolve, op.Evidence{}, 7, op.Committed)
	count(t, s, "SELECT count(*) FROM outbox", 1)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT count(*) FROM audit WHERE result='committed'", 1)
	q, p := inputs()
	q.Token = "two"
	p.Generation++
	if _, _, err = s.Admit(t.Context(), q, p); err != op.ErrConflict {
		t.Fatal("stale revision", err)
	}
	q.Base = 1
	if _, _, err = s.Admit(t.Context(), q, p); err != op.ErrConflict {
		t.Fatal("stale plan", err)
	}
	p.Previous, p.Target = p.Target, []byte("next")
	q.Candidate = []byte("new config")
	second, _, err := s.Admit(t.Context(), q, p)
	if err != nil {
		t.Fatal(err)
	}
	move(t, s, second.ID, op.Claim, op.Evidence{}, 8, op.Applying)
	move(t, s, second.ID, op.Resolve, fact(second, 9, p.Target), 10, op.Committed)
	count(t, s, "SELECT revision FROM applied", 2)
	count(t, s, "SELECT watermark FROM streams", 2)
	count(t, s, "SELECT count(*) FROM outbox", 2)
}

func TestLostCheckpointOrReservation(t *testing.T) {
	for _, change := range []string{"UPDATE checkpoints SET body=x'00'", "DELETE FROM reservations", "UPDATE operations SET generation=55"} {
		s := create(t, filepath.Join(t.TempDir(), "core.db"))
		r := accept(t, s)
		if _, err := s.db.Exec(change); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Advance(t.Context(), r.ID, op.Claim, op.Evidence{}); err != ErrIntegrity {
			t.Fatal(change, err)
		}
		count(t, s, "SELECT count(*) FROM operations WHERE phase='accepted'", 1)
	}
}

func TestCancelRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	s := create(t, path)
	r := accept(t, s)
	move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
	move(t, s, r.ID, op.Cancel, op.Evidence{}, 3, op.Compensating)
	move(t, s, r.ID, op.Resolve, op.Evidence{}, 4, op.Recovery)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, path)
	move(t, s, r.ID, op.Resolve, fact(r, 9, r.Plan.Target), 10, op.Recovery)
	count(t, s, "SELECT count(*) FROM reservations", 2)
	move(t, s, r.ID, op.Resolve, fact(r, 11, r.Plan.Previous), 12, op.Compensated)
	count(t, s, "SELECT count(*) FROM reservations", 0)
	count(t, s, "SELECT watermark FROM streams", 0)
}

func TestCrashRecovery(t *testing.T) {
	if step := os.Getenv("VPNGUARD_TEST_JOURNAL_STEP"); step != "" {
		path := os.Getenv("VPNGUARD_TEST_JOURNAL_FILE")
		s := create(t, path)
		stop := func(phase string) {
			if step == phase {
				os.Exit(17)
			}
		}
		r := accept(t, s)
		stop("accepted")
		move(t, s, r.ID, op.Claim, op.Evidence{}, 2, op.Applying)
		stop("applying")
		if err := os.WriteFile(path+".effect", r.Plan.Target, 0600); err != nil {
			t.Fatal(err)
		}
		stop("effect")
		move(t, s, r.ID, op.Verify, op.Evidence{}, 4, op.Verifying)
		stop("verifying")
		move(t, s, r.ID, op.Resolve, fact(r, 5, r.Plan.Target), 6, op.Committed)
		stop("committed")
		t.Fatal("unknown child step")
	}
	for _, step := range []string{"accepted", "applying", "effect", "verifying", "committed"} {
		t.Run(step, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "core.db")
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCrashRecovery$")
			cmd.Env = append(os.Environ(), "VPNGUARD_TEST_JOURNAL_STEP="+step, "VPNGUARD_TEST_JOURNAL_FILE="+path)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 17 {
				t.Fatalf("child: %v %s", err, out)
			}
			s := reopen(t, path)
			pending, err := s.Pending(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			q, p := inputs()
			r, created, err := s.Admit(t.Context(), q, p)
			if err != nil || created || !slices.Equal(r.Request.Candidate, q.Candidate) || !slices.Equal(r.Plan.Target, p.Target) {
				t.Fatal(r, err)
			}
			if step == "committed" && len(pending) != 0 || step != "committed" && !slices.Equal(pending, []string{r.ID}) {
				t.Fatal(pending)
			}
			actual, err := os.ReadFile(path + ".effect")
			want, events := op.Committed, 1
			if step == "accepted" || step == "applying" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				actual, want, events = r.Plan.Previous, op.Compensated, 0
			} else if err != nil {
				t.Fatal(err)
			}
			move(t, s, r.ID, op.Resolve, fact(r, 11, actual), 12, want)
			if _, err = s.Advance(t.Context(), r.ID, op.Claim, op.Evidence{}); err != op.ErrConflict {
				t.Fatal(err)
			}
			count(t, s, "SELECT count(*) FROM reservations", 0)
			count(t, s, "SELECT count(*) FROM outbox", events)
			count(t, s, "SELECT watermark FROM streams", events)
		})
	}
}
