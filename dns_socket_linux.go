//go:build linux

package main

import (
	"net"
	"syscall"
	"time"
)

func dnsListenConfig(iface string) (net.ListenConfig, error) {
	config := net.ListenConfig{}
	if iface != "" {
		config.Control = func(network, address string, raw syscall.RawConn) error {
			var optionError error
			err := raw.Control(func(fd uintptr) {
				optionError = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			})
			if err != nil {
				return err
			}
			return optionError
		}
	}
	return config, nil
}

func dnsUpstreamDialer(binding dnsEgressBinding) (net.Dialer, error) {
	dialer := net.Dialer{Timeout: time.Second}
	if binding.iface == "" {
		return dialer, nil
	}
	dialer.Control = func(_, _ string, raw syscall.RawConn) error {
		var optionErr error
		err := raw.Control(func(fd uintptr) {
			optionErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, binding.iface)
			if optionErr == nil {
				optionErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(binding.mark))
			}
		})
		if err != nil {
			return err
		}
		return optionErr
	}
	return dialer, nil
}
