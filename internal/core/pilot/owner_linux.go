package pilot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/kernel/services"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/recovery"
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
	reply    chan Result
}

// Owner runs once. Only one owner can open the same rehearsal directory.
// Hooks must honor cancellation. The worker is joined before releasing the DB.
type Owner struct {
	opts               Options
	exec               Executor
	c                  *workflow.Coordinator
	queue              chan job
	ready              chan struct{}
	mu                 sync.Mutex
	started, accepting bool
	status             *state.Object
	id                 string
	phase              op.Phase
}

func New(opts Options, e Executor) (*Owner, error) {
	if e == nil || opts.Directory == "" || opts.Epoch <= 0 || opts.Queue < 1 || opts.Queue > 64 || opts.Timeout <= 0 || opts.Timeout > time.Minute {
		return nil, op.ErrInvalid
	}
	if _, err := config.New(opts.Scope, config.Revision{Settings: opts.Baseline}); err != nil {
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
		s.Ready = o.accepting && fresh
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

// Submit is nonblocking. Queue residence consumes the same budget as execution.
func (o *Owner) Submit(ctx context.Context, cmd workflow.Command) (<-chan Result, error) {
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
	j := job{ctx: ctx, deadline: time.Now().Add(o.opts.Timeout), cmd: cmd, reply: make(chan Result, 1)}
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
func (o *Owner) publish(r op.Record, expires time.Time) error {
	var d state.Record
	if o.c == nil {
		// Startup may still be gated on an unresolved operation. No stable
		// profile has opened yet. Bind Recovery to that attempt only.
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
	rec := state.Record{Key: d.Key, Kind: state.Runtime, Version: d.Version, Owner: "services", Source: "pilot", Recorded: now, Expires: expires,
		Digest: sha256.Sum256([]byte(fmt.Sprintf("ready/%s/%d/%d", d.Key.Scope, o.opts.Epoch, d.Version.Generation)))}
	if r.ID != "" {
		rec.Kind, rec.Owner, rec.Source = state.Recovery, "journal", "checkpoint"
		rec.Digest = sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d/%d/%d", r.ID, r.Phase, r.Plan.Generation, r.Plan.Epoch, r.Updated.UnixNano())))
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
	start := time.Now()
	v, err := o.exec.Inspect(ctx, o.opts.Scope)
	if err != nil {
		return err
	}
	snap := o.c.Snapshot()
	if !v.valid(o.opts.Scope, o.opts.Epoch, start) || snap.Pending != nil || v.Actual != snap.Active.Settings {
		return state.ErrUnverified
	}
	return o.publish(op.Record{}, v.Expires)
}

func (o *Owner) Run(ctx context.Context) error {
	o.mu.Lock()
	if o.started {
		o.mu.Unlock()
		return op.ErrConflict
	}
	o.started = true
	o.mu.Unlock()
	return store.WithActive(ctx, o.opts.Directory, func(db *store.Store) error {
		life, stop := context.WithCancel(ctx)
		defer stop()
		gate := recovery.Service(db, func(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
			if p.Scope != o.opts.Scope || p.Epoch != o.opts.Epoch {
				return op.Evidence{}, state.ErrOwner
			}
			_, f, err := sealed(ctx, o.exec, p)
			return f, err
		})
		pool := services.Service{ID: "pool", Version: 1, Requires: []services.Dependency{{ID: recovery.ServiceID, Version: 1}},
			Start: func(ctx context.Context) error {
				c, err := workflow.Open(ctx, db, o.opts.Scope, o.opts.Baseline)
				if err != nil {
					return err
				}
				o.c = c
				return o.refresh(ctx)
			}, Stop: func(context.Context) error { stop(); return nil }}
		plan, err := services.Compile([]services.Service{pool, gate})
		if err != nil {
			return err
		}
		var worker sync.WaitGroup
		var failure error
		err = plan.Run(life, o.opts.Timeout, o.opts.Timeout, func(context.Context, []services.Failure) error {
			o.mu.Lock()
			o.accepting = true
			close(o.ready)
			o.mu.Unlock()
			worker.Go(func() {
				defer stop()
				defer o.drain()
				failure = o.loop(life, db)
			})
			return nil
		})
		worker.Wait()
		if errors.Is(err, recovery.ErrPending) {
			poll, cancel := context.WithTimeout(ctx, o.opts.Timeout)
			defer cancel()
			ids, e := db.Pending(poll, "")
			if e != nil {
				return errors.Join(err, e)
			}
			for _, id := range ids {
				r, e := db.Get(poll, id)
				if e != nil {
					return errors.Join(err, e)
				}
				if r.Request.Scope == o.opts.Scope {
					return errors.Join(err, o.publish(r, time.Time{}))
				}
			}
		}
		return errors.Join(err, failure)
	})
}

func (o *Owner) drain() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.accepting = false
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

func (o *Owner) loop(ctx context.Context, db *store.Store) error {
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
			work, cancel := context.WithDeadline(ctx, j.deadline)
			detach := context.AfterFunc(j.ctx, cancel)
			result := Result{Err: j.ctx.Err()}
			if result.Err == nil {
				result.Err = work.Err()
			}
			if result.Err == nil {
				result = o.execute(work, j.cmd)
			}
			detach()
			cancel()
			if result.ID != "" && !result.Replay {
				o.mu.Lock()
				o.id, o.phase = result.ID, result.Phase
				o.mu.Unlock()
			}
			j.reply <- result
		}
		if ctx.Err() != nil {
			return nil
		}
		poll, cancel := context.WithTimeout(ctx, o.opts.Timeout)
		err := o.refresh(poll)
		if err != nil {
			if id := o.Status().ID; id != "" {
				if r, e := db.Get(poll, id); e == nil && !r.Terminal() {
					err = errors.Join(err, o.publish(r, time.Time{}))
				}
			}
		}
		cancel()
		if err != nil && ctx.Err() == nil {
			return err
		}
	}
	return nil
}
