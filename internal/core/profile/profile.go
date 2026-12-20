// Package profile pairs a K02 manager with K03 snapshots for one probe pool.
// It does not own persistent operations, grant write authority or perform I/O.
package profile

import (
	"crypto/sha256"
	"fmt"
	"math"
	"sync"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/state"
)

const Reader = "probe-pool.reader"

// Normalized encodes the observable plan. Unlike the K02 candidate digest,
// this is independent of the edit's base revision, actor and reason.
// Valid scopes contain no slash. Counters are unsigned decimal numbers.
func Normalized(scope string, s config.Settings) []byte {
	return []byte(fmt.Sprintf("probe-pool/%d/%s/%d/%d", s.Schema, scope, s.Parallel, s.TimeoutMS))
}

type Snapshot struct {
	Active              config.Revision
	Pending             *config.Change
	Cancelling          bool
	ActiveState, Target state.Snapshot
}

// Profile is the sole writer of the manager and its private target object.
// An uncommitted revision is never published as the active configuration.
type Profile struct {
	mu             sync.Mutex
	config         *config.Manager
	key            state.Key
	active, target *state.Object
	desired        state.Record
	ticket         config.Ticket
	cancelling     bool
	clock          func() time.Time
}

func New(scope string, active config.Revision) (*Profile, error) {
	return Resume(scope, active, 1)
}

// Resume initializes Desired only. A durable revision cannot prove current
// observation, runtime readiness or that the executor is still authoritative.
func Resume(scope string, active config.Revision, generation uint64) (*Profile, error) {
	if generation == 0 {
		return nil, config.ErrInvalid
	}
	m, err := config.New(scope, active)
	if err != nil {
		return nil, err
	}
	p := &Profile{config: m, key: state.Key{Type: "probe-pool", ID: "settings", Scope: scope}, clock: time.Now}
	p.desired.Version.Generation = generation - 1
	obj, d, err := p.compile(active)
	if err != nil {
		return nil, err
	}
	p.active, p.target, p.desired = obj, obj, d
	return p, nil
}

// Each candidate or cancellation gets a distinct generation. A fresh object
// prevents the rejected candidate's provisional revision or evidence from
// becoming the baseline of a later attempt.
func (p *Profile) compile(next config.Revision) (*state.Object, state.Record, error) {
	now := p.clock().UTC()
	if now.Before(p.desired.Recorded) || p.desired.Version.Generation == math.MaxUint64 {
		return nil, state.Record{}, state.ErrStale
	}
	d := state.Record{Key: p.key, Kind: state.Desired, Owner: "config", Source: "profile",
		Version:  state.Version{Revision: next.Number, Generation: p.desired.Version.Generation + 1},
		Recorded: now, Digest: sha256.Sum256(Normalized(p.key.Scope, next.Settings))}
	obj, err := view(now, d)
	return obj, d, err
}

func view(now time.Time, desired state.Record, records ...state.Record) (*state.Object, error) {
	owners := state.Owners{Desired: "config", Applied: "operation", Observed: Reader, Runtime: "services", Recovery: "journal"}
	obj, err := state.New(desired.Key, owners)
	if err != nil {
		return nil, err
	}
	if err = obj.Publish(desired, now); err != nil {
		return nil, err
	}
	for _, r := range records {
		if err = obj.Publish(r, now); err != nil {
			return nil, err
		}
	}
	return obj, nil
}

func (p *Profile) Snapshot() Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	active, pending := p.config.Snapshot()
	now := p.clock()
	return Snapshot{active, pending, p.cancelling, p.active.Snapshot(now), p.target.Snapshot(now)}
}

func (p *Profile) Preview(req config.Request) (config.Plan, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.config.Preview(req)
}

// Begin accepts a digest from Preview. Only the authenticated caller supplies actor.
func (p *Profile) Begin(actor string, req config.Request, digest [32]byte) (state.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	plan, err := p.config.Preview(req)
	if err != nil {
		return state.Record{}, err
	}
	// Leave room for a compensating target even at counter exhaustion.
	if p.desired.Version.Generation >= math.MaxUint64-1 {
		return state.Record{}, state.ErrStale
	}
	obj, d, err := p.compile(config.Revision{Number: plan.Base.Number + 1, Settings: plan.Next})
	if err != nil {
		return state.Record{}, err
	}
	ticket, err := p.config.Begin(actor, req, digest)
	if err != nil {
		return state.Record{}, err
	}
	p.ticket, p.target, p.desired = ticket, obj, d
	return d, nil
}

// Cancel changes the target, retaining the reservation until a fresh read of
// the previous settings. A stale cancellation cannot interrupt a later edit.
func (p *Profile) Cancel(expected state.Record) (state.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	active, pending := p.config.Snapshot()
	if pending == nil || expected != p.desired || p.cancelling {
		return state.Record{}, config.ErrConflict
	}
	obj, d, err := p.compile(active)
	if err != nil {
		return state.Record{}, err
	}
	p.target, p.desired, p.cancelling = obj, d, true
	return d, nil
}

// Resolve is called by the operation owner with a record from the trusted
// reader. Recompute the digest from the read-back, never from the proposal.
// A valid but different observation remains available for diagnostics.
func (p *Profile) Resolve(seen state.Record, actual config.Settings) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock().UTC()
	active, pending := p.config.Snapshot()
	if pending == nil {
		return config.ErrConflict
	}
	if seen.Kind != state.Observed || seen.Digest != sha256.Sum256(Normalized(p.key.Scope, actual)) {
		return config.ErrUnverified
	}
	if !seen.Recorded.After(p.desired.Recorded) {
		return state.ErrStale
	}
	if err := p.target.Publish(seen, now); err != nil {
		return err
	}
	want := pending.Plan.Next
	if p.cancelling {
		want = active.Settings
	}
	if actual != want || seen.Digest != p.desired.Digest {
		return config.ErrUnverified
	}
	applied := p.desired
	applied.Kind, applied.Owner, applied.Source, applied.Recorded = state.Applied, "operation", "readback", now
	confirmed, err := view(now, p.desired, seen, applied)
	if err != nil {
		return err
	}
	// The ticket and settings are checked under the same exclusive lock.
	if p.cancelling {
		err = p.config.Abort(p.ticket, actual)
	} else {
		err = p.config.Commit(p.ticket, actual)
	}
	if err != nil {
		return err
	}
	p.active, p.target = confirmed, confirmed
	p.ticket, p.cancelling = config.Ticket{}, false
	return nil
}
