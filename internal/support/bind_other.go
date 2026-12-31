//go:build !linux

package support

import (
	"net"
	"syscall"
)

func bindTailDevice(_, _ string, raw syscall.RawConn) error { return ErrTailnet }

func (r *probeRoute) listen(_, _ string) (net.Listener, error) { return nil, ErrProbeRoute }
