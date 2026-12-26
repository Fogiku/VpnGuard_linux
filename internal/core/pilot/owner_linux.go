package pilot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

var (
	ErrNotReady  = errors.New("pilot is not ready")
	ErrQueueFull = errors.New("pilot queue is full")
)

type Options struct {
	Directory, Scope string
	Baseline         config.Settings
	Epoch            int64
	Queue            int
	Timeout          time.Duration
}

type job struct {
	ctx      context.Context
	deadline time.Time
	cmd      workflow.Command
	recheck  func() error
	reply    chan Result
}

// Owner runs once, alone or with other profiles in RunFleet.
// Hooks must honor cancellation. The worker is joined before releasing the DB.
type Owner struct {
	opts       Options
	exec       Executor
	c          *workflow.Coordinator
	queue      chan job
	ready      chan struct{}
	mu         sync.Mutex
	started    bool
	life       context.Context
	reads      sync.WaitGroup
	reading    bool
	journal    *store.Store
	delivering map[string]bool
	changed    chan struct{}
	status     *state.Object
	id         string
	phase      op.Phase
}

func validate(opts Options, e Executor) error {
	if e == nil || opts.Directory == "" || opts.Epoch <= 0 || opts.Queue < 1 || opts.Queue > 64 || opts.Timeout <= 0 || opts.Timeout > time.Minute {
		return op.ErrInvalid
	}
	_, err := config.New(opts.Scope, config.Revision{Settings: opts.Baseline})
	return err
}

func New(opts Options, e Executor) (*Owner, error) {
	if err := validate(opts, e); err != nil {
		return nil, err
	}
	return &Owner{opts: opts, exec: e, queue: make(chan job, opts.Queue), ready: make(chan struct{})}, nil
}

// Ready closes once at startup. Status reports current liveness.
func (o *Owner) Ready() <-chan struct{} { return o.ready }

type Status struct {
	Ready  bool
	Queued int
	ID     string
	Phase  op.Phase
	Views  state.Snapshot
}

func (o *Owner) statusLocked() Status {
	s := Status{Queued: len(o.queue), ID: o.id, Phase: o.phase}
	if o.status != nil {
		s.Views = o.status.Snapshot(time.Now())
		_, fresh := s.Views.Get(state.Runtime)
		s.Ready = o.life != nil && o.life.Err() == nil && fresh
	}
	return s
}

func (o *Owner) Status() Status {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.statusLocked()
}

func (o *Owner) Preview(req config.Request) (config.Plan, error) {
	o.mu.Lock()
	ready := o.statusLocked().Ready
	o.mu.Unlock()
	if !ready {
		return config.Plan{}, ErrNotReady
	}
	return o.c.Preview(req)
}

// Submit is the trusted internal entry point. Session adapters must use
// AuthorizedFleet so that the actor and permissions are checked again on dequeue.
func (o *Owner) Submit(ctx context.Context, cmd workflow.Command) (<-chan Result, error) {
	return o.submit(ctx, cmd, nil)
}

// Submission is nonblocking. Queue residence consumes the same budget as execution.
func (o *Owner) submit(ctx context.Context, cmd workflow.Command, recheck func() error) (<-chan Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(cmd.Actor) > 128 || len(cmd.Token) > 128 || len(cmd.Request.Reason) > 512 {
		return nil, op.ErrInvalid
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.statusLocked().Ready {
		return nil, ErrNotReady
	}
	j := job{ctx: ctx, deadline: time.Now().Add(o.opts.Timeout), cmd: cmd, recheck: recheck, reply: make(chan Result, 1)}
	select {
	case o.queue <- j:
		return j.reply, nil
	default:
		return nil, ErrQueueFull
	}
}

func (o *Owner) progress(r op.Record) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.id, o.phase = r.ID, r.Phase
}

// publish records either a time-limited service heartbeat or a reference to
// the unresolved checkpoint. It never asserts that runtime equals applied.
func (o *Owner) publish(r op.Record, v Observation) error {
	var d state.Record
	if r.ID != "" {
		// Only the durable checkpoint is authoritative after interruption.
		// A partially opened or cancelled profile may differ from it.
		d = state.Record{Key: state.Key{Scope: r.Request.Scope, Type: "probe-pool", ID: "settings"}, Kind: state.Desired, Owner: "config", Source: "checkpoint",
			Version: state.Version{Generation: uint64(r.Plan.Generation), Revision: uint64(r.Request.Base + 1)}, Recorded: r.Updated, Digest: sha256.Sum256(r.Plan.Target)}
		if r.Cancelled {
			d.Version.Generation++
			d.Version.Revision--
			d.Digest = sha256.Sum256(r.Plan.Previous)
		}
	} else {
		var ok bool
		d, ok = o.c.Snapshot().Target.Get(state.Desired)
		if !ok {
			return state.ErrStale
		}
	}
	obj, err := state.New(d.Key, state.Owners{Desired: "config", Applied: "operation", Observed: profile.Reader, Runtime: "services", Recovery: "journal"})
	if err != nil {
		return err
	}
	now := time.Now()
	if err = obj.Publish(d, now); err != nil {
		return err
	}
	rec := state.Record{Key: d.Key, Kind: state.Runtime, Version: d.Version, Owner: "services", Source: "pilot", Recorded: now, Expires: v.Expires,
		Digest: sha256.Sum256([]byte(fmt.Sprintf("ready/%s/%d/%d", d.Key.Scope, o.opts.Epoch, d.Version.Generation)))}
	if r.ID != "" {
		rec.Kind, rec.Owner, rec.Source = state.Recovery, "journal", "checkpoint"
		rec.Digest = sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d/%d/%d", r.ID, r.Phase, r.Plan.Generation, r.Plan.Epoch, r.Updated.UnixNano())))
	} else {
		seen := state.Record{Key: d.Key, Kind: state.Observed, Owner: profile.Reader, Source: "collector", Version: d.Version,
			Recorded: v.Recorded, Expires: v.Expires, Digest: sha256.Sum256(profile.Normalized(v.Scope, v.Actual))}
		if err = obj.Publish(seen, now); err != nil {
			return err
		}
	}
	if err = obj.Publish(rec, now); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.status = obj
	if r.ID != "" {
		o.id, o.phase = r.ID, r.Phase
	}
	return nil
}

func (o *Owner) refresh(ctx context.Context) error {
	snap := o.c.Snapshot()
	if snap.Pending != nil {
		return state.ErrUnverified
	}
	v, err := inspect(ctx, o.opts, o.exec, snap.Active.Settings)
	if err != nil {
		return err
	}
	return o.publish(op.Record{}, v)
}

func (o *Owner) Run(ctx context.Context) error {
	return RunFleet(ctx, o)
}

func (o *Owner) drain() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.life = nil
	o.journal = nil
	o.notifyLocked()
	if o.status != nil {
		if _, pending := o.status.Snapshot(time.Now()).Get(state.Recovery); !pending {
			o.status = nil
		}
	}
	for len(o.queue) > 0 {
		j := <-o.queue
		j.reply <- Result{Err: ErrNotReady}
	}
}

func (o *Owner) loop(ctx context.Context) error {
	for ctx.Err() == nil {
		runtime, _ := o.Status().Views.Get(state.Runtime)
		delay := max(time.Millisecond, time.Until(runtime.Expires)/2)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		case j := <-o.queue:
			timer.Stop()
			if ctx.Err() != nil {
				j.reply <- Result{Err: ErrNotReady}
				return nil
			}
			work, cancel := context.WithDeadline(ctx, j.deadline)
			detach := context.AfterFunc(j.ctx, cancel)
			result := Result{Err: j.ctx.Err()}
			if result.Err == nil {
				result.Err = work.Err()
			}
			if result.Err == nil && j.recheck != nil {
				result.Err = j.recheck()
			}
			admitted := result.Err == nil
			if admitted {
				result = o.execute(work, j.cmd)
			}
			detach()
			cancel()
			// Publish the verified snapshot before waking subscribers or
			// acknowledging a new commit. Previously the next request
			// could read the preceding revision after a successful reply.
			committed := result.ID != "" && !result.Replay && result.Phase == op.Committed
			var refreshErr error
			if committed {
				poll, finish := context.WithTimeout(ctx, o.opts.Timeout)
				refreshErr = o.refresh(poll)
				finish()
				if refreshErr != nil {
					result.Err = refreshErr
				}
			}
			if result.ID != "" && !result.Replay {
				o.mu.Lock()
				o.id, o.phase = result.ID, result.Phase
				if result.Phase == op.Committed {
					o.notifyLocked()
				}
				o.mu.Unlock()
			}
			// A revoked session cannot receive operation details. Preserve
			// the owner's actual status for recovery and authorized readers.
			if admitted && j.recheck != nil {
				if err := j.recheck(); err != nil {
					result = Result{Err: err}
				}
			}
			j.reply <- result
			if committed {
				if ctx.Err() != nil {
					return nil
				}
				if refreshErr != nil {
					return refreshErr
				}
				continue
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		poll, cancel := context.WithTimeout(ctx, o.opts.Timeout)
		err := o.refresh(poll)
		cancel()
		if err != nil && ctx.Err() == nil {
			return err
		}
	}
	return nil
}
