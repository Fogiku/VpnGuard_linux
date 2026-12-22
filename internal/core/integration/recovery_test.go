package integration

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/kernel/services"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
)

func seedRecovery(t *testing.T, s *store.Store, i int) op.Record {
	t.Helper()
	scope := fmt.Sprint("scope-", i)
	p := op.Plan{Generation: 1, Epoch: 2, Resources: []string{scope}, Previous: []byte("old"), Target: []byte("new")}
	if err := s.InitScope(t.Context(), scope, p.Previous); err != nil {
		t.Fatal(err)
	}
	q := op.Request{Key: op.Key{Actor: "admin", Scope: scope, Token: "change"}, Deadline: time.Now().Add(time.Hour), Candidate: []byte("cfg")}
	r, ok, err := s.Admit(t.Context(), q, p)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if i%2 == 0 {
		r, err = s.Advance(t.Context(), r.ID, op.Claim, op.Evidence{})
		if err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func freshFact(p recovery.Probe, observed string) op.Evidence {
	now := time.Now().UTC()
	return op.Evidence{ID: p.ID, Generation: p.Generation, Epoch: p.Epoch, Recorded: now, Expires: now.Add(time.Minute),
		Digest: op.Digest([]byte(observed)), Fenced: true, Verified: true}
}

func TestRecoveryOnStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	s, err := store.Create(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	facts := map[string]string{}
	for i := range 66 {
		r := seedRecovery(t, s, i)
		facts[r.ID] = "old"
		if r.Claimed {
			facts[r.ID] = "new"
		}
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	read := func(_ context.Context, p recovery.Probe) (op.Evidence, error) {
		if p.Resources[0] != p.Scope {
			t.Fatal(p)
		}
		p.Resources[0] = "mutated by reader"
		return freshFact(p, facts[p.ID]), nil
	}
	summary, err := recovery.Recover(t.Context(), s, read)
	if err != nil || summary != (recovery.Summary{Checked: 66, Committed: 33, Compensated: 33}) {
		t.Fatal(summary, err)
	}
	again, err := recovery.Recover(t.Context(), s, read)
	if err != nil || again != (recovery.Summary{}) {
		t.Fatal(again, err)
	}
}

func TestReadinessRequiresRecovery(t *testing.T) {
	s, err := store.Create(t.Context(), filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	uncertain := seedRecovery(t, s, 0)
	other := seedRecovery(t, s, 1)
	stale := time.Now().Add(-time.Minute)
	for _, mode := range []string{"error", "cached", "success"} {
		ready, admit := false, false
		read := func(_ context.Context, p recovery.Probe) (op.Evidence, error) {
			if p.ID == other.ID {
				return freshFact(p, "old"), nil
			}
			fact := freshFact(p, "new")
			if mode == "error" {
				return fact, errors.New("reader offline")
			}
			if mode == "cached" {
				fact.Recorded = stale
			}
			return fact, nil
		}
		gate := recovery.Service(s, read)
		admission := services.Service{ID: "admission", Version: 1, Requires: []services.Dependency{{ID: gate.ID, Version: gate.Version}},
			Start: func(context.Context) error { admit = true; return nil }, Stop: func(context.Context) error { return nil }}
		plan, err := services.Compile([]services.Service{admission, gate})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		err = plan.Run(ctx, 5*time.Second, time.Second, func(context.Context, []services.Failure) error { ready = true; cancel(); return nil })
		cancel()
		if mode == "success" {
			if err != nil || !ready || !admit {
				t.Fatal(mode, ready, admit, err)
			}
		} else {
			if !errors.Is(err, recovery.ErrPending) || ready || admit {
				t.Fatal(mode, ready, admit, err)
			}
			ids, err := s.Pending(t.Context(), "")
			if err != nil || len(ids) != 1 || ids[0] != uncertain.ID {
				t.Fatal(ids, err)
			}
		}
	}
}

func TestRecoveryInterrupted(t *testing.T) {
	s, err := store.Create(t.Context(), filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := seedRecovery(t, s, 0)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err = recovery.Recover(ctx, s, func(_ context.Context, p recovery.Probe) (op.Evidence, error) {
		cancel()
		return freshFact(p, "new"), nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	got, err := s.Get(t.Context(), r.ID)
	if err != nil || got.Phase != op.Applying {
		t.Fatal(got, err)
	}
	_, err = recovery.Recover(t.Context(), s, func(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
		if _, err := s.Advance(ctx, r.ID, op.Cancel, op.Evidence{}); err != nil {
			t.Fatal(err)
		}
		return freshFact(p, "new"), nil
	})
	if !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	got, err = s.Get(t.Context(), r.ID)
	if err != nil || got.Phase != op.Compensating {
		t.Fatal(got, err)
	}
}
