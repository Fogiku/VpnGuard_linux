package pilot

import (
	"context"
	"errors"
	"time"

	"vpnguard/internal/core/config"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/workflow"
)

var ErrDenied = errors.New("profile access denied")

type Rights uint8

const (
	ViewProfile Rights = 1 << iota
	ReadHistory
	ApplyPolicy
	ReviewRecovery
)

// Access comes from the authenticated session. Revision must change when
// the session or its grants are replaced, including revocation and regrant.
type Access struct {
	Actor, Scope string
	Revision     uint64
	Expires      time.Time
	Rights       Rights
}

func (g Access) allows(scope string, need Rights, now time.Time) bool {
	const known = ViewProfile | ReadHistory | ApplyPolicy | ReviewRecovery
	return g.Scope == scope && g.Revision != 0 && g.Rights&^known == 0 &&
		g.Rights&need == need && now.Before(g.Expires) &&
		(op.Key{Actor: g.Actor, Scope: scope, Token: "access"}).Valid()
}

// AccessSource is bound by the trusted transport to one authenticated
// session. It must be concurrency-safe, nonblocking and return false on
// revocation or lookup failure. Neither the source nor Access is a wire input.
type AccessSource func(scope string) (Access, bool)

// AuthorizedFleet is the only handle the session adapter needs. Keep raw
// Owners, executor access and the constructor on the trusted side.
type AuthorizedFleet struct {
	inventory Inventory
	source    AccessSource
	owners    map[string]*Owner
}

func NewAuthorizedFleet(source AccessSource, owners ...*Owner) (*AuthorizedFleet, error) {
	return NewFleetWithInventory(source, nil, owners...)
}

// ModuleSummary is a trusted host observation. It carries no per-installation
// identifier, credential, path or access to the child process.
type ModuleSummary struct {
	Scope                           string
	Observed                        time.Time
	Installed, Enabled, Subscribers int
	Starts, Deliveries              uint64
}
type Inventory func(scope string) (ModuleSummary, bool)

func NewFleetWithInventory(source AccessSource, inventory Inventory, owners ...*Owner) (*AuthorizedFleet, error) {
	if source == nil || len(owners) == 0 || len(owners) > MaxProfiles {
		return nil, op.ErrInvalid
	}
	f := &AuthorizedFleet{source: source, inventory: inventory, owners: make(map[string]*Owner, len(owners))}
	for _, o := range owners {
		if o == nil || o.ready == nil || o.opts.Directory != owners[0].opts.Directory {
			return nil, op.ErrInvalid
		}
		if f.owners[o.opts.Scope] != nil {
			return nil, op.ErrConflict
		}
		f.owners[o.opts.Scope] = o
	}
	return f, nil
}

type permission struct {
	owner  *Owner
	source AccessSource
	grant  Access
	need   Rights
}

func (f *AuthorizedFleet) authorize(ctx context.Context, scope string, need Rights) (permission, error) {
	if err := ctx.Err(); err != nil {
		return permission{}, err
	}
	o := f.owners[scope]
	if o == nil {
		return permission{}, ErrDenied
	}
	g, ok := f.source(scope)
	if !ok || !g.allows(scope, need, time.Now()) {
		return permission{}, ErrDenied
	}
	return permission{owner: o, source: f.source, grant: g, need: need}, nil
}

// A renewed grant cannot revive a queued command from a prior session.
func (p permission) recheck() error {
	g, ok := p.source(p.grant.Scope)
	now := time.Now()
	if !ok || !g.allows(p.grant.Scope, p.need, now) || g.Actor != p.grant.Actor ||
		g.Revision != p.grant.Revision || !now.Before(p.grant.Expires) {
		return ErrDenied
	}
	return nil
}

// Submission deliberately carries neither an actor nor an executor epoch.
type Submission struct {
	Token    string
	Request  config.Request
	Digest   [32]byte
	Deadline time.Time
}

// Submit checks permission before queue admission and again before the
// worker looks up the operation key. After admission the durable operation
// follows normal verification and recovery even if the session goes away.
// A denied reply does not imply the operation was rolled back.
func (f *AuthorizedFleet) Submit(ctx context.Context, scope string, in Submission) (<-chan Result, error) {
	p, err := f.authorize(ctx, scope, ApplyPolicy)
	if err != nil {
		return nil, err
	}
	cmd := workflow.Command{Actor: p.grant.Actor, Token: in.Token, Request: in.Request, Digest: in.Digest, Deadline: in.Deadline}
	return p.owner.submit(ctx, cmd, p.recheck)
}

// ProfileInfo exposes only the operations offered by the remote pilot.
// It is a point-in-time description, never an authorization token.
type ProfileInfo struct {
	Modules                    *ModuleSummary
	Status                     Status
	QueueLimit                 int
	CanSetPool, CanReadHistory bool
}

func (f *AuthorizedFleet) Inspect(ctx context.Context, scope string) (ProfileInfo, error) {
	p, err := f.authorize(ctx, scope, ViewProfile)
	if err != nil {
		return ProfileInfo{}, err
	}
	v := ProfileInfo{Status: p.owner.Status(), QueueLimit: cap(p.owner.queue), CanSetPool: p.grant.Rights&ApplyPolicy != 0, CanReadHistory: p.grant.Rights&ReadHistory != 0}
	if f.inventory != nil {
		if s, ok := f.inventory(scope); ok && s.Scope == scope {
			age := time.Since(s.Observed)
			if age >= 0 && age < 6*time.Second {
				v.Modules = &s
			}
		}
	}
	if err = p.recheck(); err != nil {
		return ProfileInfo{}, err
	}
	return v, nil
}
func (f *AuthorizedFleet) Status(ctx context.Context, scope string) (Status, error) {
	p, err := f.authorize(ctx, scope, ViewProfile)
	if err != nil {
		return Status{}, err
	}
	status := p.owner.Status()
	if err = p.recheck(); err != nil {
		return Status{}, err
	}
	return status, nil
}

func (f *AuthorizedFleet) Preview(ctx context.Context, scope string, req config.Request) (config.Plan, error) {
	p, err := f.authorize(ctx, scope, ViewProfile)
	if err != nil {
		return config.Plan{}, err
	}
	plan, err := p.owner.Preview(req)
	if check := p.recheck(); check != nil {
		return config.Plan{}, check
	}
	return plan, err
}

func (f *AuthorizedFleet) History(ctx context.Context, scope string, after uint64, limit int) (workflow.HistoryPage, error) {
	p, err := f.authorize(ctx, scope, ReadHistory)
	if err != nil {
		return workflow.HistoryPage{}, err
	}
	page, err := p.owner.History(ctx, after, limit)
	if check := p.recheck(); check != nil {
		return workflow.HistoryPage{}, check
	}
	return page, err
}

func (f *AuthorizedFleet) PreviewRestore(ctx context.Context, scope string, source, expected uint64, reason string) (config.Request, config.Plan, error) {
	p, err := f.authorize(ctx, scope, ViewProfile|ReadHistory)
	if err != nil {
		return config.Request{}, config.Plan{}, err
	}
	req, plan, err := p.owner.PreviewRestore(ctx, source, expected, reason)
	if check := p.recheck(); check != nil {
		return config.Request{}, config.Plan{}, check
	}
	return req, plan, err
}
