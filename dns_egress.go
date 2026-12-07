package main

import (
	"fmt"
	"net"
	"time"
)

type dnsEgressBinding struct {
	iface string
	mark  uint32
}

func validateDNSBinding(id, upstream string) error {
	if id == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(upstream)
	if err != nil || !validDNSUpstream(upstream) || net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("для привязки DNS к выходу нужен внешний IPv4-адрес DNS и числовой порт")
	}
	p := findEgress(id)
	if p == nil {
		return fmt.Errorf("неизвестный выход DNS %q", id)
	}
	exit := p.Exit()
	if exit == nil || exit.Block || exit.TCPOnly || exit.Queue {
		return fmt.Errorf("выход DNS %q должен поддерживать UDP и иметь сетевой интерфейс", id)
	}
	return nil
}

func selectedDNSBinding(id, upstream string) (dnsEgressBinding, error) {
	rtMu.Lock()
	global := rt.Global
	disabled := rt.Policy[id].Disabled
	rtMu.Unlock()
	var proof geoProof
	if global.strictGeo() {
		var ok bool
		proof, ok = geoApproved(global, time.Now())[id]
		if !ok {
			return dnsEgressBinding{}, fmt.Errorf("DNS требует выхода с подтверждённой страной %s", global.Country)
		}
	}
	if id == "" {
		return dnsEgressBinding{}, nil
	}
	if err := validateDNSBinding(id, upstream); err != nil {
		return dnsEgressBinding{}, err
	}
	p := findEgress(id)
	e := p.Exit()
	if disabled || !p.Ready() || !extraIfaceName.MatchString(e.Iface) || e.Iface == "lo" || global.strictGeo() && proof.Iface != e.Iface {
		return dnsEgressBinding{}, fmt.Errorf("выход DNS %q недоступен", id)
	}
	resources, err := currentRouteResources()
	if err != nil {
		return dnsEgressBinding{}, fmt.Errorf("назначение выхода DNS: %w", err)
	}
	for _, r := range resources {
		if r.Owner == id {
			return dnsEgressBinding{iface: e.Iface, mark: r.Mark}, nil
		}
	}
	return dnsEgressBinding{}, fmt.Errorf("выход DNS %q не получил назначение маршрутизации", id)
}
