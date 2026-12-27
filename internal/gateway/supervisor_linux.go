package gateway

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/gateway/spool"
)

// Supervise is an explicit opt-in to offline sampling and reconnect. Only
// a verified controller can receive observations. Sessions never share
// unacknowledged commands or cached local permissions.
func Supervise(ctx context.Context, addr netip.AddrPort, socket, scope, dir string, creds Credentials) error {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || !remote.ValidScope(scope) {
		return remote.ErrProtocol
	}
	id, err := prepare(addr, creds, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, id.until)
	defer cancel()
	// Bind the stream to both end certificates, profile and local endpoint.
	// Equivalent PEM encodings of the same certificate keep their cursor.
	data, _ := json.Marshal([][]byte{[]byte(socket), []byte(scope), id.pin.Raw, id.pair.Leaf.Raw})
	binding := sha256.Sum256(data)
	queue, err := spool.Open(dir, binding)
	if err != nil {
		return err
	}
	defer queue.Close()
	return superviseQueue(ctx, addr, socket, scope, id, queue)
}

func superviseQueue(ctx context.Context, addr netip.AddrPort, socket, scope string, id identity, queue *spool.Queue) error {
	var err error
	delay := time.Second
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		started := time.Now()
		err = runSession(ctx, addr, socket, scope, id, queue)
		if err == nil || errors.Is(err, spool.ErrSpool) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// An unavailable or revoked local session cannot supply new samples.
		// It is never treated as proof the service itself is unhealthy.
		if err = sample(ctx, socket, scope, queue); errors.Is(err, spool.ErrSpool) {
			return err
		}
		if time.Since(started) >= remote.Idle {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(2*delay, 15*time.Second)
	}
}

// sample opens a fresh local session with only a typed snapshot request.
// On refusal, there is no fallback to another profile or stale status.
func sample(ctx context.Context, socket, scope string, queue *spool.Queue) error {
	until := time.Now().Add(3 * time.Second)
	dial := net.Dialer{Deadline: until}
	c, err := dial.DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err = c.SetDeadline(until); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(c, remote.MaxFrame)
	h, err := remote.Read[remote.Hello](reader)
	if err != nil || !h.Valid(scope) {
		return remote.ErrProtocol
	}
	q := remote.Request{Session: h.Session, Sequence: 1, ID: "local", Scope: h.Scope, Method: "snapshot", DeadlineMS: until.UnixMilli()}
	if err = remote.Write(c, q); err != nil {
		return err
	}
	r, err := remote.Read[remote.Reply](reader)
	if err != nil || !r.Valid(q) {
		return remote.ErrProtocol
	}
	return queue.Record(time.Now(), r.Ready, r.Revision, r.Generation)
}

// A fresh authorized snapshot precedes each historical frame. Deliver at
// most one per request, so backlog cannot starve the next command. Loss of
// an ACK causes replay of the same (Stream, Number) in a new session.
func deliver(queue *spool.Queue, w io.Writer, in *bufio.Reader, session string, snapshot remote.Reply) error {
	d, err := queue.Head(time.Now(), session, snapshot.Sequence)
	if err != nil {
		return err
	}
	if d.Sample.Number != 0 && (snapshot.Revision != d.Sample.Revision || snapshot.Generation != d.Sample.Generation || snapshot.Ready != d.Sample.Ready) {
		d.Stale = true
	}
	if err = remote.Write(w, d); err != nil {
		return err
	}
	if d.Sample.Number == 0 {
		return nil
	}
	ack, err := remote.Read[remote.Ack](in)
	if err != nil || ack != d.Receipt() {
		return remote.ErrProtocol
	}
	return queue.Confirm(ack.Number)
}
