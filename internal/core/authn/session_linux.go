package authn

import (
	"context"
	"net"
	"slices"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
)

type Session struct {
	authority *Authority
	revision  uint64
	account   Account
	conn      *net.UnixConn
	expires   time.Time
}

// A signal (including Go scheduler preemption) can interrupt ppoll even
// with zero timeout. Retry only EINTR while RawConn still pins the same
// descriptor. Persistent interruption and every socket event fail closed.
func peerConnected(fd int32, poll func([]unix.PollFd, int) (int, error)) bool {
	for range 4 {
		fds := []unix.PollFd{{Fd: fd, Events: unix.POLLRDHUP}}
		count, err := poll(fds, 0)
		if err != unix.EINTR {
			return err == nil && count == 0 && fds[0].Revents == 0
		}
	}
	return false
}

// peer requires a connected Unix stream. RawConn pins the descriptor while
// checking the kernel credentials captured at connect. Poll never consumes
// a request, and treats even a half-closed client as a lost session.
func peer(conn *net.UnixConn) *unix.Ucred {
	if conn == nil {
		return nil
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	var result *unix.Ucred
	err = raw.Control(func(fd uintptr) {
		n := int(fd)
		kind, err := unix.GetsockoptInt(n, unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_STREAM {
			return
		}
		addr, err := unix.Getpeername(n)
		if _, ok := addr.(*unix.SockaddrUnix); err != nil || !ok {
			return
		}
		cred, err := unix.GetsockoptUcred(n, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil || cred.Pid <= 0 {
			return
		}
		if !peerConnected(int32(n), unix.Poll) {
			return
		}
		result = cred
	})
	if err != nil {
		return nil
	}
	return result
}

// Bind takes ownership of an accepted connection on success. Use a fresh
// connection for each session. The transport must never relay a session or
// pass its descriptor between principals. SO_PEERCRED identifies the peer
// at connection time, not the sender of each subsequent message.
func (a *Authority) Bind(conn *net.UnixConn, ttl time.Duration) (*Session, error) {
	p := a.current.Load()
	if p == nil || ttl <= 0 {
		return nil, ErrDenied
	}
	cred := peer(conn)
	if cred == nil {
		return nil, ErrDenied
	}
	account, ok := p.byUID[cred.Uid]
	if !ok || len(account.Profiles) == 0 || account.GID != cred.Gid || a.current.Load() != p {
		return nil, ErrDenied
	}
	return &Session{authority: a, revision: p.revision, account: account, conn: conn, expires: time.Now().Add(ttl)}, nil
}

// Close revokes the session and closes the server's side of the stream.
func (s *Session) Close() error { return s.conn.Close() }

func (s *Session) role(scope string) (Role, bool) {
	if s == nil || s.authority == nil {
		return Role{}, false
	}
	role, ok := s.account.Profiles[scope]
	if !ok {
		return Role{}, false
	}
	cred := peer(s.conn)
	if cred == nil || cred.Uid != s.account.UID || cred.Gid != s.account.GID ||
		!time.Now().Before(s.expires) || s.authority.current.Load().revision != s.revision {
		return Role{}, false
	}
	return role, true
}

// Access implements pilot.AccessSource for pilot.NewAuthorizedFleet.
func (s *Session) Access(scope string) (pilot.Access, bool) {
	role, ok := s.role(scope)
	if !ok || role.Rights == 0 {
		return pilot.Access{}, false
	}
	return pilot.Access{Actor: s.account.actor(), Scope: scope, Revision: s.revision, Expires: s.expires, Rights: role.Rights}, true
}

// AuthorizeRPC implements rpc.Authorize. Mapping a module identity to an
// event projection never grants that module lifecycle or raw store access.
func (s *Session) AuthorizeRPC(method rpc.Method, profile, module string) bool {
	role, ok := s.role(profile)
	return ok && slices.Contains(role.RPC[module], method)
}

// Subscription binds the consumer cursor to the authenticated actor.
// DeliverNext rechecks the grant before delivery and acknowledgement.
func (s *Session) Subscription(scope string, limits store.ReplayLimits) (store.Subscription, error) {
	role, ok := s.role(scope)
	if !ok || !role.Events {
		return store.Subscription{}, ErrDenied
	}
	actor := s.account.actor()
	return store.Subscription{
		Consumer: actor, Profile: scope, Limits: limits,
		Allowed: func(ctx context.Context, consumer, profile string, snapshot bool) bool {
			if ctx.Err() != nil || consumer != actor || profile != scope {
				return false
			}
			r, ok := s.role(scope)
			return ok && r.Events && (!snapshot || r.Snapshots)
		},
	}, nil
}
