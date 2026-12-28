package netapi

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"syscall"
	"time"
)

// Peer is supplied by the local launcher. Pin the process as well as both
// Linux IDs. Each request uses a fresh stream, never a shared session.
type Peer struct {
	UID, GID uint32
	PID      int32
}

func (p Peer) Check(c *net.UnixConn) error {
	if p.PID <= 0 || c == nil {
		return ErrDenied
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return ErrDenied
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		u, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = e == nil && u.Pid == p.PID && u.Uid == p.UID && u.Gid == p.GID
	})
	if !ok || err != nil {
		return ErrDenied
	}
	return nil
}

// One frame in each direction per connection. A verb or result byte is
// followed by a big endian uint16 length and at most one v1 JSON object.
const (
	DoExecute byte = 1 + iota
	DoRecover
	DoInspect
)
const (
	ResultOK byte = iota
	ResultAbsent
	ResultConflict
	ResultDenied
	ResultExpired
	ResultIncompatible
	ResultInvalid
	ResultUnknown
)

func ReadFrame(r io.Reader) (byte, []byte, error) {
	var header [3]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, ErrTransport
	}
	n := binary.BigEndian.Uint16(header[1:])
	if n > 4096 {
		return 0, nil, ErrInvalid
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, ErrTransport
	}
	return header[0], b, nil
}

func WriteFrame(w io.Writer, tag byte, b []byte) error {
	if len(b) > 4096 {
		return ErrInvalid
	}
	header := [3]byte{tag}
	binary.BigEndian.PutUint16(header[1:], uint16(len(b)))
	if n, err := w.Write(header[:]); err != nil || n != len(header) {
		return ErrTransport
	}
	if len(b) > 0 {
		if n, err := w.Write(b); err != nil || n != len(b) {
			return ErrTransport
		}
	}
	return nil
}

// Client binds exactly one approved operation and its inverse. The supplied
// commands let Inspect validate the receipt even after the caller restarts.
type Client struct {
	Socket            string
	Server            Peer
	Apply, Compensate Command
}

var _ Broker = Client{}

func (c Client) Execute(ctx context.Context, q Command) (Receipt, error) {
	return c.call(ctx, DoExecute, q)
}
func (c Client) Recover(ctx context.Context, q Command) (Receipt, error) {
	return c.call(ctx, DoRecover, q)
}
func (c Client) Inspect(ctx context.Context, id string, phase Phase) (Receipt, error) {
	q := c.Apply
	if phase == Compensate {
		q = c.Compensate
	}
	if q.OperationID != id || phase != q.Phase {
		return Receipt{}, ErrConflict
	}
	return c.call(ctx, DoInspect, q)
}

func (c Client) call(ctx context.Context, verb byte, q Command) (Receipt, error) {
	var zero Receipt
	if q.Validate() != nil || !filepath.IsAbs(c.Socket) || filepath.Clean(c.Socket) != c.Socket {
		return zero, ErrInvalid
	}
	if q.Phase == Apply && c.Apply != q || q.Phase == Compensate && c.Compensate != q {
		return zero, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return zero, errors.Join(ErrTransport, ctx.Err())
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = c.Server.Check(conn.(*net.UnixConn)); err != nil {
		return zero, err
	}
	end, _ := ctx.Deadline()
	b, _ := json.Marshal(q)
	if conn.SetDeadline(end) != nil || WriteFrame(conn, verb, b) != nil {
		return zero, ErrTransport
	}
	code, data, err := ReadFrame(conn)
	if err != nil {
		return zero, errors.Join(ErrTransport, ctx.Err())
	}
	if code == ResultAbsent && verb == DoInspect && len(data) == 0 {
		return zero, ErrNoAttempt
	}
	var failure error
	switch code {
	case ResultOK:
	case ResultDenied:
		failure = ErrDenied
	case ResultConflict:
		failure = ErrConflict
	case ResultInvalid:
		failure = ErrInvalid
	case ResultExpired:
		failure = ErrExpired
	case ResultIncompatible:
		failure = ErrIncompatible
	case ResultUnknown:
		failure = ErrTransport
	default:
		return zero, ErrTransport
	}
	if len(data) == 0 && failure != nil {
		return zero, failure
	}
	r, err := DecodeReceipt(data, q)
	if err != nil || (r.Status == "executed") != (failure == nil) {
		return zero, ErrTransport
	}
	return r, failure
}
