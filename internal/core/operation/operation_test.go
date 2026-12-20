package operation

import (
	"slices"
	"testing"
	"time"
)

var start = time.Unix(100, 0).UTC()

func at(n int) time.Time { return start.Add(time.Duration(n) * time.Second) }
func input() (Request, Plan) {
	return Request{Key: Key{"actor", "scope", "key"}, Candidate: []byte("candidate"), Deadline: at(10)}, Plan{1, 2, []byte("old"), []byte("new"), []string{"z", "a"}}
}
func sample(t *testing.T) Record {
	t.Helper()
	q, p := input()
	r, err := New("id", q, p, start)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func read(n int) Evidence {
	return Evidence{"id", 1, 2, Digest([]byte("new")), at(n), at(n + 2), true, true}
}
func step(t *testing.T, r Record, a Action, e Evidence, n int, want Phase) Record {
	t.Helper()
	next, err := r.Next(a, e, at(n))
	if err != nil || next.Phase != want {
		t.Fatalf("%v -> %v, %v, want %v", r.Phase, next.Phase, err, want)
	}
	return next
}

func TestCanonicalCheckpoint(t *testing.T) {
	q, p := input()
	r, err := New("id", q, p, start)
	if err != nil || p.Resources[0] != "z" {
		t.Fatal(err)
	}
	q.Candidate[0] = 'x'
	p.Resources[0] = "x"
	p.Target[0] = 'x'
	p.Previous[0] = 'x'
	if r.Request.Intent() == q.Intent() || !slices.Equal(r.Plan.Resources, []string{"a", "z"}) || string(r.Plan.Target) != "new" || string(r.Plan.Previous) != "old" {
		t.Fatal("caller mutated checkpoint")
	}
	q, p = input()
	q.Deadline = at(11)
	if q.Intent() != r.Request.Intent() {
		t.Fatal("deadline changed intent")
	}
	for _, bad := range [][]string{{"a", "a"}, {" x"}, {"x\n"}, {""}, nil, make([]string, 33)} {
		p.Resources = bad
		if _, err := New("id", q, p, start); err != ErrInvalid {
			t.Fatal(bad, err)
		}
	}
	q, p = input()
	if _, err := New("id", q, p, at(10)); err != ErrExpired {
		t.Fatal(err)
	}
	q.Candidate = make([]byte, 65537)
	if _, err := New("id", q, p, start); err != ErrInvalid {
		t.Fatal(err)
	}
}

func TestPhasesAndDeadline(t *testing.T) {
	r := sample(t)
	for _, tc := range []struct {
		a    Action
		n    int
		want error
	}{{Claim, 10, ErrExpired}, {Verify, 1, ErrConflict}, {Claim, -1, ErrInvalid}, {0, 1, ErrInvalid}} {
		if _, err := r.Next(tc.a, Evidence{}, at(tc.n)); err != tc.want {
			t.Fatal(tc, err)
		}
	}
	step(t, r, Resolve, read(1), 2, Recovery)
	r = step(t, r, Claim, Evidence{}, 1, Applying)
	late := step(t, r, Resolve, read(9), 10, Recovery)
	if _, err := late.Next(Claim, Evidence{}, at(11)); err != ErrConflict {
		t.Fatal(err)
	}
	r = step(t, r, Verify, Evidence{}, 2, Verifying)
	r = step(t, r, Resolve, read(3), 4, Committed)
	step(t, r, Cancel, Evidence{}, 5, Committed)
	if _, err := r.Next(Claim, Evidence{}, at(6)); err != ErrConflict {
		t.Fatal(err)
	}
}

func TestCancelPreservedAcrossUnknown(t *testing.T) {
	r := sample(t)
	step(t, r, Cancel, Evidence{}, 1, Compensated)
	r = step(t, r, Claim, Evidence{}, 1, Applying)
	r = step(t, r, Cancel, Evidence{}, 2, Compensating)
	r = step(t, r, Cancel, Evidence{}, 3, Compensating)
	r = step(t, r, Resolve, Evidence{}, 4, Recovery)
	r = step(t, r, Resolve, read(5), 6, Recovery)
	old := read(11)
	old.Digest = Digest(r.Plan.Previous)
	step(t, r, Resolve, old, 12, Compensated)
}

func TestIndependentReadBack(t *testing.T) {
	r := step(t, sample(t), Claim, Evidence{}, 1, Applying)
	for _, bad := range []func(*Evidence){
		func(e *Evidence) { e.ID = "wrong" }, func(e *Evidence) { e.Generation++ }, func(e *Evidence) { e.Epoch++ },
		func(e *Evidence) { e.Recorded = at(1) }, func(e *Evidence) { e.Recorded = at(4) }, func(e *Evidence) { e.Expires = at(3) },
		func(e *Evidence) { e.Verified = false }, func(e *Evidence) { e.Fenced = false }, func(e *Evidence) { e.Digest = "mixed" },
	} {
		e := read(2)
		bad(&e)
		uncertain := step(t, r, Resolve, e, 3, Recovery)
		step(t, uncertain, Resolve, read(3), 4, Recovery)
		step(t, uncertain, Resolve, read(4), 5, Committed)
	}
}
