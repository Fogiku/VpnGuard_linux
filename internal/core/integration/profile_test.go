package integration

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/reconcile"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
)

// Only the test assembles the six packages. There is no live executor.
func TestCandidateThroughJournalAndReadback(t *testing.T) {
	ctx := t.Context()
	const scope = "office"
	initial := config.Settings{Schema: 1, Parallel: 3, TimeoutMS: 60}
	next := config.Settings{Schema: 1, Parallel: 5, TimeoutMS: 60}
	p, err := profile.New(scope, config.Revision{Settings: initial})
	if err != nil {
		t.Fatal(err)
	}
	req := config.Request{Settings: next, Reason: "budget"}
	candidate, err := p.Preview(req)
	if err != nil {
		t.Fatal(err)
	}
	d, err := p.Begin("admin", req, candidate.Digest)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Create(ctx, filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	plan := op.Plan{Generation: int64(d.Version.Generation), Epoch: 1, Previous: profile.Normalized(scope, initial),
		Target: profile.Normalized(scope, next), Resources: []string{scope}}
	if err = s.InitScope(ctx, scope, plan.Previous); err != nil {
		t.Fatal(err)
	}
	q := op.Request{Key: op.Key{Actor: "admin", Scope: scope, Token: "change"}, Base: int64(candidate.Base.Number),
		Candidate: plan.Target, Deadline: time.Now().Add(time.Minute)}
	r, created, err := s.Admit(ctx, q, plan)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	sample := func(actual config.Settings) state.Record {
		now := time.Now().UTC()
		return state.Record{Key: d.Key, Kind: state.Observed, Owner: profile.Reader, Source: "test-reader",
			Version: d.Version, Recorded: now, Expires: now.Add(time.Minute), Digest: sha256.Sum256(profile.Normalized(scope, actual))}
	}
	inspect := func(want reconcile.Status) (reconcile.Input, reconcile.Plan) {
		t.Helper()
		in := reconcile.Input{Key: d.Key, Snapshot: p.Snapshot().Target, Owner: "worker", Epoch: 1, Enabled: true}
		result, err := reconcile.Build("worker", time.Now(), []reconcile.Input{in}, 1)
		if err != nil || len(result.Findings) != 1 || result.Findings[0].Status != want {
			t.Fatalf("expected %s, got %+v: %v", want, result.Findings, err)
		}
		return in, result
	}
	inspect(reconcile.Observe)
	if err = p.Resolve(sample(initial), initial); err != config.ErrUnverified {
		t.Fatal(err)
	}
	in, changes := inspect(reconcile.Drift)
	if len(changes.Repairs) != 1 || !changes.Repairs[0].StillNeeded(in, time.Now()) {
		t.Fatal("missing bounded proposal")
	}
	if _, err = s.Advance(ctx, r.ID, op.Claim, op.Evidence{}); err != nil {
		t.Fatal(err)
	}
	effect := time.Now()
	if _, err = s.Advance(ctx, r.ID, op.Verify, op.Evidence{}); err != nil {
		t.Fatal(err)
	}
	seen := sample(next)
	fact := op.Evidence{ID: r.ID, Epoch: plan.Epoch, Generation: plan.Generation, Digest: hex.EncodeToString(seen.Digest[:]),
		Recorded: seen.Recorded, Expires: seen.Expires, Fenced: true, Verified: true}
	result, err := s.Advance(ctx, r.ID, op.Resolve, fact)
	if err != nil || result.Phase != op.Committed {
		t.Fatal(result.Phase, err)
	}
	if err = p.Resolve(seen, next); err != nil {
		t.Fatal(err)
	}
	current, check := inspect(reconcile.Current)
	if len(check.Repairs) != 0 || !changes.Repairs[0].Verified(current, effect, time.Now()) {
		t.Fatal("confirmed repair lost")
	}
	if snap := p.Snapshot(); snap.Active.Number != uint64(result.Request.Base+1) || snap.Pending != nil {
		t.Fatal("revision mismatch")
	}
	if replay, created, err := s.Admit(ctx, q, plan); err != nil || created || replay.ID != r.ID || replay.Phase != op.Committed {
		t.Fatal("duplicate", err)
	}
}
