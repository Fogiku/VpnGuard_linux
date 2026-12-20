// Package workflow coordinates one isolated probe-pool profile. The caller
// owns the store and must serialize startup recovery before opening writers.
package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
)

// Journal is the subset of the durable store used by this owner.
type Journal interface {
	LoadHead(context.Context, string, []byte) (store.Head, error)
	History(context.Context, string, int64, int) (store.HistoryPage, error)
	Lookup(context.Context, op.Request) (op.Record, bool, error)
	Admit(context.Context, op.Request, op.Plan) (op.Record, bool, error)
	Advance(context.Context, string, op.Action, op.Evidence) (op.Record, error)
	Get(context.Context, string) (op.Record, error)
	ResolvePending(context.Context, op.Record, op.Evidence) (op.Record, error)
}

// Coordinator is the sole writer for a scope. No executor runs in this package.
type Coordinator struct {
	mu      sync.Mutex
	db      Journal
	scope   string
	p       *profile.Profile
	pending string
}

func Open(ctx context.Context, db Journal, scope string, baseline config.Settings) (*Coordinator, error) {
	if db == nil {
		return nil, op.ErrInvalid
	}
	h, err := db.LoadHead(ctx, scope, profile.Normalized(scope, baseline))
	if err != nil {
		return nil, err
	}
	s, err := parseSettings(scope, h.Target)
	if err != nil {
		return nil, err
	}
	p, err := profile.Resume(scope, config.Revision{Number: uint64(h.Revision), Settings: s}, uint64(max(1, h.Generation)))
	if err != nil {
		return nil, err
	}
	return &Coordinator{db: db, scope: scope, p: p}, nil
}

func parseSettings(scope string, data []byte) (config.Settings, error) {
	tail, ok := strings.CutPrefix(string(data), "probe-pool/1/"+scope+"/")
	s := config.Settings{Schema: 1}
	if !ok {
		return config.Settings{}, store.ErrIntegrity
	}
	if _, err := fmt.Sscanf(tail, "%d/%d", &s.Parallel, &s.TimeoutMS); err != nil || !bytes.Equal(data, profile.Normalized(scope, s)) {
		return config.Settings{}, store.ErrIntegrity
	}
	return s, nil
}

func (c *Coordinator) Snapshot() profile.Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.p.Snapshot()
}

func (c *Coordinator) Preview(req config.Request) (config.Plan, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.p.Preview(req)
}

type Command struct {
	Actor, Token string
	Request      config.Request
	Digest       [32]byte
	Epoch        int64
	Deadline     time.Time
}

// Start requires an authenticated actor, a secret-free reason and a trusted
// epoch. Only a true result grants one dispatch. Replays return status even
// after the base revision changes or the deadline passes.
func (c *Coordinator) Start(ctx context.Context, cmd Command) (op.Record, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero op.Record
	req := cmd.Request
	q := op.Request{
		Key:  op.Key{Actor: cmd.Actor, Scope: c.scope, Token: cmd.Token},
		Base: int64(req.ExpectedRevision), Candidate: profile.Normalized(c.scope, req.Settings),
		Deadline: cmd.Deadline, Reason: req.Reason,
	}
	if prior, found, err := c.db.Lookup(ctx, q); err != nil || found {
		return prior, false, err
	}
	if c.pending != "" {
		return zero, false, op.ErrConflict
	}
	preview, err := c.p.Preview(req)
	if err != nil {
		return zero, false, err
	}
	if preview.Digest != cmd.Digest {
		return zero, false, config.ErrConflict
	}
	d, ok := c.p.Snapshot().Target.Get(state.Desired)
	if !ok || d.Version.Generation >= math.MaxInt64-1 {
		return zero, false, state.ErrStale
	}
	plan := op.Plan{
		Generation: int64(d.Version.Generation) + 1, Epoch: cmd.Epoch,
		Previous: profile.Normalized(c.scope, preview.Base.Settings), Target: q.Candidate,
		Resources: []string{"probe-pool/" + c.scope},
	}
	r, created, err := c.db.Admit(ctx, q, plan)
	if err != nil || !created {
		return r, false, err
	}
	c.pending = r.ID
	if _, err = c.p.Begin(cmd.Actor, req, cmd.Digest); err != nil {
		return r, false, err
	}
	claimed, err := c.db.Advance(ctx, c.pending, op.Claim, op.Evidence{})
	if err != nil {
		// Keep the durable ID for status lookup even on an ambiguous claim.
		return r, false, err
	}
	return claimed, true, nil
}

// Cancel persists intent before changing the target. A claimed operation
// retains its reservation until independent verification of the old settings.
func (c *Coordinator) Cancel(ctx context.Context, id string) (op.Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == "" || id != c.pending {
		return op.Record{}, op.ErrConflict
	}
	r, err := c.db.Advance(ctx, id, op.Cancel, op.Evidence{})
	if err != nil {
		return r, err
	}
	if r.Phase == op.Compensated {
		return r, c.restorePrevious(r)
	}
	snap := c.p.Snapshot()
	if !snap.Cancelling {
		d, _ := snap.Target.Get(state.Desired)
		_, err = c.p.Cancel(d)
	}
	return r, err
}

func (c *Coordinator) restorePrevious(r op.Record) error {
	p, err := profile.Resume(c.scope, c.p.Snapshot().Active, uint64(r.Plan.Generation)+1)
	if err == nil {
		c.p, c.pending = p, ""
	}
	return err
}

// Reader must observe the resource independently and establish a writer
// fence. The probe contains neither the target nor its expected digest.
type Reader func(context.Context, recovery.Probe) (config.Settings, op.Evidence, error)

func (c *Coordinator) checkpoint(ctx context.Context, id string) (op.Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == "" || id != c.pending {
		return op.Record{}, op.ErrConflict
	}
	r, err := c.db.Get(ctx, id)
	if err != nil {
		return r, err
	}
	if r.Phase == op.Applying {
		return c.db.Advance(ctx, id, op.Verify, op.Evidence{})
	}
	if r.Terminal() || !r.Claimed {
		return op.Record{}, op.ErrConflict
	}
	return r, nil
}

// Check waits without locks. ResolvePending rejects any change (including
// cancellation) made during the observation. SQLite always commits first.
func (c *Coordinator) Check(ctx context.Context, id string, read Reader) (op.Record, error) {
	if read == nil {
		return op.Record{}, op.ErrInvalid
	}
	r, err := c.checkpoint(ctx, id)
	if err != nil {
		return r, err
	}
	probe := recovery.Probe{ID: id, Scope: c.scope, Generation: r.Plan.Generation, Epoch: r.Plan.Epoch, Resources: slices.Clone(r.Plan.Resources)}
	start := time.Now().UTC()
	actual, fact, readErr := read(ctx, probe)
	data := profile.Normalized(c.scope, actual)
	if readErr != nil || fact.Recorded.Before(start) || fact.Digest != op.Digest(data) {
		fact = op.Evidence{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if id != c.pending {
		return op.Record{}, op.ErrConflict
	}
	next, err := c.db.ResolvePending(ctx, r, fact)
	if err != nil {
		return next, err
	}
	switch next.Phase {
	case op.Compensated:
		return next, c.restorePrevious(next)
	case op.Committed:
		d, _ := c.p.Snapshot().Target.Get(state.Desired)
		seen := state.Record{Key: d.Key, Version: d.Version, Kind: state.Observed, Owner: profile.Reader, Source: "collector", Digest: sha256.Sum256(data), Recorded: fact.Recorded, Expires: fact.Expires}
		if err = c.p.Resolve(seen, actual); err != nil {
			// The proof may expire during the durable commit. Retain the new
			// revision without claiming a fresh observation in memory.
			p, resumeErr := profile.Resume(c.scope, config.Revision{Number: uint64(r.Request.Base + 1), Settings: actual}, uint64(r.Plan.Generation))
			if resumeErr != nil {
				return next, resumeErr
			}
			c.p = p
		}
		c.pending = ""
		return next, nil
	default:
		if readErr != nil {
			return next, readErr
		}
		return next, config.ErrUnverified
	}
}
