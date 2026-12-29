package support

import "syscall"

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
