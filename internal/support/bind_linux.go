package support

import (
	"context"
	"net"
	"syscall"
)

func bindTailDevice(_, _ string, raw syscall.RawConn) error {
	var bindErr error
	err := raw.Control(func(fd uintptr) {
		bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, tailDevice)
	})
	if err != nil {
		return err
	}
	return bindErr
}

// Set both options before bind/listen so that the initial SYN-ACK also
// follows the requested policy. Binding to a device constrains ingress too.
func (r *replyRoute) listen(network, address string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var optErr error
		err := raw.Control(func(fd uintptr) {
			if r.name != "" {
				optErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, r.name)
			}
			if optErr == nil {
				optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, ProbeDirectMark)
			}
		})
		if err != nil || optErr != nil {
			return ErrReplyRoute
		}
		return nil
	}}
	return lc.Listen(context.Background(), network, address)
}
