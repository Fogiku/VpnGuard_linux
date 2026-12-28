// Package broker serves one independently staged network operation. The
// private host control pipe is the only way to replace or revoke the writer.
package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"

	"vpnguard/internal/netapi"
)

type Executor interface {
	netapi.Broker
	Recover(context.Context, netapi.Command) (netapi.Receipt, error)
}

func status(err error) byte {
	switch {
	case err == nil:
		return netapi.ResultOK
	case errors.Is(err, netapi.ErrNoAttempt):
		return netapi.ResultAbsent
	case errors.Is(err, netapi.ErrDenied):
		return netapi.ResultDenied
	case errors.Is(err, netapi.ErrExpired):
		return netapi.ResultExpired
	case errors.Is(err, netapi.ErrConflict):
		return netapi.ResultConflict
	case errors.Is(err, netapi.ErrInvalid):
		return netapi.ResultInvalid
	case errors.Is(err, netapi.ErrIncompatible):
		return netapi.ResultIncompatible
	default:
		return netapi.ResultUnknown
	}
}

// Serve owns ln. Cancellation joins an in-flight call before returning.
// One short-lived connection at a time bounds memory and admission order.
func Serve(ctx context.Context, ln *net.UnixListener, peer netapi.Peer, target Executor) error {
	if ln == nil {
		return netapi.ErrInvalid
	}
	defer ln.Close()
	if peer.PID <= 0 || target == nil {
		return netapi.ErrDenied
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for ctx.Err() == nil {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		exchange(ctx, c, peer, target)
	}
	return ctx.Err()
}
func exchange(parent context.Context, c *net.UnixConn, peer netapi.Peer, target Executor) {
	defer c.Close()
	if peer.Check(c) != nil {
		return
	}
	stop := context.AfterFunc(parent, func() { c.Close() })
	defer stop()
	if c.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	verb, data, err := netapi.ReadFrame(c)
	if err != nil {
		return
	}
	q, err := netapi.DecodeCommand(data)
	if err != nil || parent.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	if c.SetDeadline(end) != nil {
		return
	}
	var r netapi.Receipt
	switch verb {
	case netapi.DoExecute:
		r, err = target.Execute(ctx, q)
	case netapi.DoRecover:
		r, err = target.Recover(ctx, q)
	case netapi.DoInspect:
		if bound, ok := target.(interface {
			InspectBound(context.Context, netapi.Command) (netapi.Receipt, error)
		}); ok {
			r, err = bound.InspectBound(ctx, q)
		} else {
			r, err = target.Inspect(ctx, q.OperationID, q.Phase)
		}
	default:
		return
	}
	var reply []byte
	if r != (netapi.Receipt{}) {
		if r.Validate(q) != nil {
			return
		}
		reply, _ = json.Marshal(r)
	}
	_ = netapi.WriteFrame(c, status(err), reply)
}
