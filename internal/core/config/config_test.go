package config

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

var initial = Revision{7, Settings{1, 4, 500}}
var edit = Request{7, Settings{1, 6, 800}, "adjust checks"}

func manager(t *testing.T, scope string) *Manager {
	t.Helper()
	m, err := New(scope, initial)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func preview(t *testing.T, m *Manager, r Request) Plan {
	t.Helper()
	p, err := m.Preview(r)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidation(t *testing.T) {
	for _, scope := range []string{"", "a:b", "a b", strings.Repeat("x", 65)} {
		if _, err := New(scope, initial); err != ErrInvalid {
			t.Fatalf("accepted scope %q", scope)
		}
	}
	if _, err := New("p", Revision{}); err != ErrVersion {
		t.Fatal(err)
	}
	if _, err := New("p", Revision{maxRevision + 1, initial.Settings}); err != ErrInvalid {
		t.Fatal(err)
	}
	last, err := New("Test-_42", Revision{maxRevision, initial.Settings})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := last.Preview(Request{maxRevision, edit.Settings, edit.Reason}); err != ErrConflict {
		t.Fatal("allowed revision overflow")
	}
	if _, err := (&Manager{}).Preview(Request{0, edit.Settings, edit.Reason}); err != ErrInvalid {
		t.Fatal("uninitialized manager")
	}
	m := manager(t, "a")
	for _, v := range []struct {
		settings Settings
		want     error
	}{
		{Settings{2, 1, 1}, ErrVersion}, {Settings{1, 0, 1}, ErrInvalid}, {Settings{1, 65, 1}, ErrInvalid},
		{Settings{1, 1, 0}, ErrInvalid}, {Settings{1, 1, 60001}, ErrInvalid},
		{initial.Settings, ErrUnchanged}, {Settings{1, 1, 1}, nil}, {Settings{1, 64, 60000}, nil},
	} {
		if _, err := m.Preview(Request{7, v.settings, "test"}); err != v.want {
			t.Errorf("%v: got %v want %v", v.settings, err, v.want)
		}
	}
	digest := preview(t, m, edit).Digest
	for _, s := range []string{"", "   ", "a\nb", "\xff", strings.Repeat("x", 513)} {
		if _, err := m.Begin(s, edit, digest); err != ErrInvalid {
			t.Error("invalid actor", err)
		}
		r := edit
		r.Reason = s
		if _, err := m.Begin("actor", r, digest); err != ErrInvalid {
			t.Error("invalid reason", err)
		}
	}
}

func TestCandidateIsolationAndCommit(t *testing.T) {
	m := manager(t, "home")
	r := edit
	p := preview(t, m, r)
	want := []Difference{{"parallel", 4, 6}, {"timeoutMs", 500, 800}}
	if p.Base != initial || p.Scope != "home" || !slices.Equal(p.Diff(), want) {
		t.Fatal(p)
	}
	if active, pending := m.Snapshot(); active != initial || pending != nil {
		t.Fatal("preview was not read-only")
	}
	other := manager(t, "office")
	if _, err := other.Begin("alice", r, p.Digest); err != ErrConflict {
		t.Fatal("digest reused across scopes")
	}
	altered := r
	altered.Settings.Parallel++
	if _, err := m.Begin("alice", altered, p.Digest); err != ErrConflict {
		t.Fatal("accepted altered settings")
	}
	ticket, err := m.Begin("alice", r, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	r.Settings.TimeoutMS++
	p.Next.Parallel++
	active, pending := m.Snapshot()
	if active != initial || pending == nil || pending.Plan.Next != edit.Settings {
		t.Fatal("proposal changed active revision or aliased input")
	}
	pending.Plan.Next.TimeoutMS++
	pending.Actor = "nobody"
	if m.Commit(ticket, r.Settings) != ErrUnverified || m.Abort(ticket, r.Settings) != ErrUnverified {
		t.Fatal("accepted mixed observation")
	}
	if _, err := m.Begin("bob", edit, p.Digest); err != ErrConflict || len(m.History()) != 0 {
		t.Fatal("failed read-back released reservation or committed")
	}
	if err := m.Commit(ticket, edit.Settings); err != nil {
		t.Fatal(err)
	}
	active, pending = m.Snapshot()
	if active != (Revision{8, edit.Settings}) || pending != nil || m.Commit(ticket, edit.Settings) != ErrConflict {
		t.Fatal("invalid committed snapshot or replay")
	}
	h := m.History()
	if len(h) != 1 || h[0].Revision != 8 || h[0].CommittedUTC.IsZero() || h[0].Change.Actor != "alice" ||
		h[0].Change.Reason != edit.Reason || !slices.Equal(h[0].Change.Plan.Diff(), want) {
		t.Fatal(h)
	}
	h[0] = Entry{}
	if m.History()[0].Revision != 8 {
		t.Fatal("history is mutable")
	}
	if _, err := m.Begin("alice", edit, p.Digest); err != ErrConflict {
		t.Fatal("stale revision accepted")
	}
}

func TestAbortAndRetry(t *testing.T) {
	m := manager(t, "home")
	d := preview(t, m, edit).Digest
	first, err := m.Begin("alice", edit, d)
	if err != nil {
		t.Fatal(err)
	}
	if m.Abort(Ticket{}, initial.Settings) != ErrConflict || m.Abort(first, initial.Settings) != nil {
		t.Fatal("invalid cancellation")
	}
	second, err := m.Begin("alice", edit, d)
	if err != nil {
		t.Fatal(err)
	}
	if m.Abort(first, initial.Settings) != ErrConflict || m.Commit(first, edit.Settings) != ErrConflict {
		t.Fatal("old attempt resolved a new reservation")
	}
	if m.Abort(second, initial.Settings) != nil || len(m.History()) != 0 {
		t.Fatal("abort changed history")
	}
}

func TestConcurrentWriters(t *testing.T) {
	m := manager(t, "home")
	const writers = 128
	var winners atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		r := edit
		r.Settings.TimeoutMS += uint32(i)
		d := preview(t, m, r).Digest
		wg.Go(func() {
			<-start
			ticket, err := m.Begin("writer", r, d)
			if err == ErrConflict {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			winners.Add(1)
			if err := m.Commit(ticket, r.Settings); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 || len(m.History()) != 1 {
		t.Fatal(winners.Load())
	}
}

func TestBoundedHistory(t *testing.T) {
	m := manager(t, "home")
	for i := 0; i < historyLimit+2; i++ {
		r := edit
		r.ExpectedRevision += uint64(i)
		r.Settings.TimeoutMS += uint32(i)
		p := preview(t, m, r)
		if i > 0 && len(p.Diff()) != 1 {
			t.Fatal(p)
		}
		ticket, err := m.Begin("operator", r, p.Digest)
		if err != nil || m.Commit(ticket, r.Settings) != nil {
			t.Fatal(i, err)
		}
	}
	h := m.History()
	if len(h) != historyLimit || h[0].Revision != 10 || h[len(h)-1].Revision != 9+historyLimit {
		t.Fatal("wrong history window")
	}
}
