//go:build !linux

package main

import (
	"fmt"
	"net"
	"time"
)

func dnsListenConfig(iface string) (net.ListenConfig, error) {
	if iface != "" {
		return net.ListenConfig{}, fmt.Errorf("привязка клиентского DNS к интерфейсу доступна в Linux")
	}
	return net.ListenConfig{}, nil
}

func dnsUpstreamDialer(binding dnsEgressBinding) (net.Dialer, error) {
	if binding.iface != "" {
		return net.Dialer{}, fmt.Errorf("выбор интерфейса вышестоящего DNS доступен в Linux")
	}
	return net.Dialer{Timeout: time.Second}, nil
}
