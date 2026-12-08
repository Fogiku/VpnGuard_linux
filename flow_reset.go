package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

func managedFlowSources(clients []WgClient, zones []IngressZone) []string {
	var sources []string
	for _, client := range clients {
		if ip, err := netip.ParseAddr(client.IP); err == nil && ip.Is4() {
			sources = append(sources, netip.PrefixFrom(ip, 32).String())
		}
	}
	for _, zone := range zones {
		sources = append(sources, zone.Sources...)
	}
	slices.Sort(sources)
	return slices.Compact(sources)
}

func resetManagedFlows() (string, error) {
	if !applyMu.TryLock() {
		return "", errors.New("дождитесь завершения сетевой операции")
	}
	defer applyMu.Unlock()
	if routesStarting.Load() || hasRoutePending() || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return "", errors.New("сброс доступен после завершения сетевых изменений")
	}
	zones, err := configuredIngress()
	if err != nil {
		return "", err
	}
	sources := managedFlowSources(wgMod.Clients(), zones)
	if len(sources) == 0 {
		return "Нет зарегистрированных источников для сброса", nil
	}
	if Sim {
		return "Имитация сброса потоков клиентов VpnGuard", nil
	}
	links, err := net.InterfaceAddrs()
	if err != nil {
		return "", fmt.Errorf("не удалось определить адреса шлюза: %w", err)
	}
	var local []string
	for _, address := range links {
		if p, err := netip.ParsePrefix(address.String()); err == nil && p.Addr().Is4() {
			local = append(local, p.Addr().String())
		}
	}
	if len(local) == 0 {
		return "", errors.New("нет подтверждённых IPv4-адресов шлюза")
	}
	input, _ := json.Marshal(map[string][]string{"networks": sources, "local": local})
	output, _, code := runJSONCommand(22*time.Second, string(input), "python3", "-I", "-c", flowSnapshotScript, "--reset-managed")
	var result struct {
		Removed, Missing int
		Incomplete       bool
	}
	if code != 0 || json.Unmarshal([]byte(output), &result) != nil {
		return "", errors.New("не удалось подтвердить результат сброса через conntrack")
	}
	Log("INFO", "Сброс потоков клиентов: удалено %d, завершились самостоятельно %d, неполный=%t", result.Removed, result.Missing, result.Incomplete)
	if result.Incomplete {
		return "", fmt.Errorf("сброс завершён частично. Удалено потоков: %d", result.Removed)
	}
	return fmt.Sprintf("Сброшено IPv4-потоков клиентов: %d", result.Removed), nil
}
