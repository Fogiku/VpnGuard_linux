//go:build !linux

package support

import "syscall"

func bindTailDevice(_, _ string, raw syscall.RawConn) error { return ErrTailnet }
