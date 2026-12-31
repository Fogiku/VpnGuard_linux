//go:build !linux

package support

import (
	"net"
	"syscall"
)

func bindTailDevice(_, _ string, raw syscall.RawConn) error { return ErrTailnet }

func (r *replyRoute) listen(_, _ string) (net.Listener, error) { return nil, ErrReplyRoute }
