// Package management binds the experimental control protocol to a locally
// authenticated fleet. The gateway cannot supply an actor, role or plan.
package management

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/core/config"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/state"
)

type Stream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

// Serve owns the connection, never the fleet. Its caller binds the peer
// credentials on this same connection and selects a single local scope.
func Serve(ctx context.Context, c Stream, f *pilot.AuthorizedFleet, scope string) error {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	h := remote.Hello{Version: 1, Session: rand.Text(), Scope: scope}
	if !h.Valid(scope) || f == nil {
		return remote.ErrProtocol
	}
	if _, err := f.Status(ctx, scope); err != nil {
		return err
	}
	if err := c.SetDeadline(time.Now().Add(remote.Idle)); err != nil {
		return err
	}
	if err := remote.Write(c, h); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(c, remote.MaxFrame)
	for seq := uint64(1); ; seq++ {
		if err := c.SetDeadline(time.Now().Add(remote.Idle)); err != nil {
			return err
		}
		q, err := remote.Read[remote.Request](reader)
		if err != nil || !q.Valid(h, seq, time.Now()) {
			return remote.ErrProtocol
		}
		until := time.UnixMilli(q.DeadlineMS)
		if err = c.SetDeadline(until); err != nil {
			return err
		}
		task, cancel := context.WithDeadline(ctx, until)
		r, err := handle(task, f, q)
		cancel()
		if err != nil {
			return err
		}
		if err = remote.Write(c, r); err != nil {
			return err
		}
		if r.Code == "closed" {
			return nil
		}
	}
}
func handle(ctx context.Context, f *pilot.AuthorizedFleet, q remote.Request) (remote.Reply, error) {
	r := remote.Reply{Sequence: q.Sequence, ID: q.ID, Code: "snapshot"}
	if q.Method == "close" {
		r.Code = "closed"
		return r, nil
	}
	if e := q.Change; e != nil {
		req := config.Request{ExpectedRevision: e.Expected, Reason: "remote pilot", Settings: config.Settings{Schema: 1, Parallel: e.Parallel, TimeoutMS: e.TimeoutMS}}
		p, err := f.Preview(ctx, q.Scope, req)
		r.Code = "rejected"
		// A retry can have a stale base. The owner checks its durable key
		// and intent before accepting any new operation.
		if err == nil || errors.Is(err, config.ErrConflict) {
			results, err := f.Submit(ctx, q.Scope, pilot.Submission{Request: req, Digest: p.Digest, Token: q.ID, Deadline: time.UnixMilli(q.DeadlineMS)})
			if err == nil {
				select {
				case <-ctx.Done():
					return r, ctx.Err()
				case result, ok := <-results:
					r.Code = "unknown"
					if ok && result.Err == nil && result.Phase == operation.Committed {
						r.Code = "committed"
						r.Replay = result.Replay
					}
					if errors.Is(result.Err, operation.ErrConflict) || errors.Is(result.Err, config.ErrConflict) || errors.Is(result.Err, pilot.ErrDenied) {
						r.Code = "rejected"
					}
				}
			}
		}
	}
	if q.Method == "history" {
		page, err := f.History(ctx, q.Scope, q.After, remote.PageSize)
		switch {
		case errors.Is(err, pilot.ErrDenied):
			r.Code = "denied"
		case errors.Is(err, operation.ErrConflict):
			r.Code = "conflict"
		case err != nil:
			r.Code = "unavailable"
		default:
			r.Code = "history"
			r.History = &remote.Page{Watermark: page.Watermark, Entries: make([]remote.Revision, 0, len(page.Entries))}
			for _, entry := range page.Entries {
				next := entry.Change.Plan.Next
				r.History.Entries = append(r.History.Entries, remote.Revision{Number: entry.Revision, AtMS: entry.CommittedUTC.UnixMilli(), Parallel: next.Parallel, TimeoutMS: next.TimeoutMS})
			}
		}
	}
	var status pilot.Status
	if q.Method == "capabilities" {
		info, err := f.Inspect(ctx, q.Scope)
		if err != nil {
			return r, err
		}
		status = info.Status
		r.Code = "capabilities"
		r.Capabilities = &remote.Capabilities{SetPool: info.CanSetPool, History: info.CanReadHistory, QueueLimit: info.QueueLimit, Queued: status.Queued, MaxFrame: remote.MaxFrame, MaxDeadlineMS: remote.Idle.Milliseconds()}
		if m := info.Modules; m != nil {
			r.Capabilities.Modules = &remote.ModuleSummary{Installed: m.Installed, Enabled: m.Enabled, Subscribers: m.Subscribers, Starts: m.Starts, Deliveries: m.Deliveries, AtMS: m.Observed.UnixMilli()}
		}
		if info.CanReadHistory {
			r.Capabilities.PageSize = remote.PageSize
		}
	} else {
		var err error
		status, err = f.Status(ctx, q.Scope)
		if err != nil {
			return remote.Reply{}, err
		}
	}
	r.Ready = status.Ready
	if d, ok := status.Views.Get(state.Desired); ok {
		r.Revision = d.Version.Revision
		r.Generation = d.Version.Generation
	}
	return r, nil
}
