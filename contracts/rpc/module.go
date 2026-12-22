// Package rpc defines the typed v1 module boundary for trusted in-process tests.
// A transport adapter must authenticate the peer before binding an Authorize
// callback. IDs supplied by a caller never establish identity or permissions.
package rpc

import (
	"context"
	"errors"
	"regexp"
	"time"
)

type Code string

const (
	Validation   Code = "validation"
	Conflict     Code = "conflict"
	Unavailable  Code = "unavailable"
	Timeout      Code = "timeout"
	Incompatible Code = "incompatible"
	Denied       Code = "denied"
	Canceled     Code = "canceled"
)

func (c Code) Error() string { return string(c) }

type Method string

const (
	Start  Method = "module.start"
	Health Method = "module.health"
	Stop   Method = "module.stop"
)

type Request struct {
	APIVersion                 uint64
	ModuleID, ProfileID        string
	OperationID, CorrelationID string
	Generation                 uint64
}

var id = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func ValidID(s string) bool { return id.MatchString(s) }

func (r Request) Validate() error {
	if r.APIVersion != 1 {
		return Incompatible
	}
	if !ValidID(r.ModuleID) || !ValidID(r.ProfileID) ||
		!ValidID(r.OperationID) || !ValidID(r.CorrelationID) ||
		r.Generation == 0 || r.Generation > 1<<53-1 {
		return Validation
	}
	return nil
}

type Ready struct{ Generation uint64 }

// Module owns its lifetime after Start returns. Stop must be idempotent,
// including after a partially successful or canceled startup.
type Module interface {
	Start(context.Context, Request) (Ready, error)
	Health(context.Context, Request) (Ready, error)
	Stop(context.Context, Request) error
}

// Authorize is a trusted, nonblocking check of the current session's rights.
type Authorize func(method Method, profileID, moduleID string) bool

// Client binds one module instance and one profile. If a hook ignores
// cancellation, its slot stays occupied until it actually returns.
type Client struct {
	moduleID, profileID string
	handler             Module
	budget              time.Duration
	authorize           Authorize
	busy                chan struct{}
}

func NewClient(moduleID, profileID string, handler Module, budget time.Duration, authorize Authorize) (*Client, error) {
	if !ValidID(moduleID) || !ValidID(profileID) || handler == nil || budget <= 0 || authorize == nil {
		return nil, Validation
	}
	return &Client{
		moduleID: moduleID, profileID: profileID, handler: handler,
		budget: budget, authorize: authorize, busy: make(chan struct{}, 1),
	}, nil
}

func (c *Client) Start(ctx context.Context, r Request) (Ready, error) {
	ready, _, err := c.Dispatch(ctx, Start, r)
	return ready, err
}

func (c *Client) Health(ctx context.Context, r Request) (Ready, error) {
	ready, _, err := c.Dispatch(ctx, Health, r)
	return ready, err
}

func (c *Client) Stop(ctx context.Context, r Request) error {
	_, _, err := c.Dispatch(ctx, Stop, r)
	return err
}

type result struct {
	ready Ready
	err   error
}

// Dispatch additionally reports whether the hook may have run. After
// dispatch even a Denied error can come from a partially started module.
// A caller must confirm shutdown before discarding such an instance.
func (c *Client) Dispatch(parent context.Context, method Method, r Request) (ready Ready, dispatched bool, err error) {
	if method != Start && method != Health && method != Stop {
		return Ready{}, false, Incompatible
	}
	if err := r.Validate(); err != nil {
		return Ready{}, false, err
	}
	ctx, cancel := context.WithTimeout(parent, c.budget)
	defer cancel()
	if r.ModuleID != c.moduleID || r.ProfileID != c.profileID || !c.authorize(method, r.ProfileID, r.ModuleID) {
		return Ready{}, false, Denied
	}
	if err := ctx.Err(); err != nil {
		return Ready{}, false, publicError(err)
	}
	select {
	case c.busy <- struct{}{}:
	default:
		return Ready{}, false, Conflict
	}
	done := make(chan result, 1)
	go func() {
		res := c.invoke(ctx, method, r)
		<-c.busy
		done <- res
	}()
	select {
	case <-ctx.Done():
		return Ready{}, true, publicError(ctx.Err())
	case res := <-done:
		if err := ctx.Err(); err != nil {
			return Ready{}, true, publicError(err)
		}
		return res.ready, true, res.err
	}
}

func (c *Client) invoke(ctx context.Context, method Method, r Request) (res result) {
	defer func() {
		if recover() != nil {
			res = result{err: Unavailable}
		}
	}()
	if err := ctx.Err(); err != nil {
		return result{err: publicError(err)}
	}
	switch method {
	case Start:
		res.ready, res.err = c.handler.Start(ctx, r)
	case Health:
		res.ready, res.err = c.handler.Health(ctx, r)
	case Stop:
		res.err = c.handler.Stop(ctx, r)
	}
	if res.err != nil {
		return result{err: publicError(res.err)}
	}
	if method != Stop && res.ready.Generation != r.Generation {
		return result{err: Conflict}
	}
	return res
}

// Never expose arbitrary module errors, panic values or unknown codes.
func publicError(err error) Code {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return Timeout
	case errors.Is(err, context.Canceled):
		return Canceled
	}
	var code Code
	if errors.As(err, &code) {
		switch code {
		case Validation, Conflict, Unavailable, Timeout, Incompatible, Denied, Canceled:
			return code
		}
	}
	return Unavailable
}
