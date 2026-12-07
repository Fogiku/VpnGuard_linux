package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (z IngressZone) service() (string, string) {
	switch z.Role {
	case "wireguard-server":
		return "wg-quick@" + z.Interface + ".service", filepath.Join("/etc/wireguard", z.Interface+".conf")
	case "amneziawg-server":
		return "awg-quick@" + z.Interface + ".service", filepath.Join("/etc/amnezia/amneziawg", z.Interface+".conf")
	}
	return "", ""
}

func (z IngressZone) validateServiceProfile(text string) error {
	if err := verifyColdWireGuard(text); err != nil {
		return err
	}
	section := ""
	peers := 0
	current := false
	trusted := func(candidate netip.Prefix) bool {
		for _, raw := range z.Sources {
			prefix := netip.MustParsePrefix(raw)
			if prefix.Bits() <= candidate.Bits() && prefix.Contains(candidate.Addr()) {
				return true
			}
		}
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			if section == "[peer]" && !current {
				return fmt.Errorf("у пира нет разрешённого адреса")
			}
			section, current = strings.ToLower(line), false
			if section == "[peer]" {
				peers++
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if section == "[interface]" && key == "address" {
			for _, raw := range strings.Split(value, ",") {
				address, err := netip.ParsePrefix(strings.TrimSpace(raw))
				if err != nil || !address.Addr().Is4() || !trusted(address.Masked()) {
					return fmt.Errorf("адрес сервера выходит за объявленные для %s сети", z.Interface)
				}
			}
		}
		if section != "[peer]" || key != "allowedips" {
			continue
		}
		for _, raw := range strings.Split(value, ",") {
			peer, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil || peer != peer.Masked() || !peer.Addr().Is4() {
				return fmt.Errorf("AllowedIPs дополнительного сервера должен содержать разрешённые IPv4-префиксы")
			}
			if !trusted(peer) {
				return fmt.Errorf("AllowedIPs выходит за объявленные для %s сети", z.Interface)
			}
			current = true
		}
	}
	if peers == 0 || !current {
		return fmt.Errorf("нужен хотя бы один настроенный пир с AllowedIPs")
	}
	return nil
}

func ingressServiceUp(zone IngressZone) bool {
	unit, _ := zone.service()
	if Sim && unit != "" {
		return active(unit)
	}
	link, err := net.InterfaceByName(zone.Interface)
	return err == nil && link.Flags&net.FlagUp != 0
}

func manageIngressService(iface, action, requester, candidate string) error {
	if action != "start" && action != "stop" && action != "restart" && action != "save-profile" {
		return fmt.Errorf("недопустимое действие входящего VPN")
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	unlock, err := lockRouteFiles()
	if err != nil {
		return err
	}
	defer unlock()
	if err = requireNoRelease(); err != nil {
		return err
	}
	if err = requireNoNetplanChange(); err != nil {
		return err
	}
	if err = requireNoWGJournal(); err != nil {
		return err
	}
	if hasRoutePending() || routesStarting.Load() {
		return errRoutePending
	}
	zones, err := configuredIngress()
	if err != nil {
		return err
	}
	if err = validateIngressRoles(zones, egressProviders()); err != nil {
		return err
	}
	for _, z := range zones {
		if z.Interface != iface || !z.Managed {
			continue
		}
		unit, profile := z.service()
		if action != "start" && ingressZoneFor(zones, requester) == iface {
			return fmt.Errorf("откройте панель через другой вход перед остановкой этого VPN")
		}
		if !Sim {
			if err = checkIngressGuard(zones); err != nil {
				return err
			}
		}
		if action == "save-profile" {
			if ingressServiceUp(z) || active(unit) {
				return fmt.Errorf("остановите службу перед заменой профиля")
			}
			if len(candidate) == 0 || len(candidate) > 65536 {
				return fmt.Errorf("размер профиля должен быть от 1 байта до 64 КиБ")
			}
			if err = z.validateServiceProfile(candidate); err != nil {
				return err
			}
			if Sim {
				return S.WriteFile(profile, candidate, 0600)
			}
			if err = os.MkdirAll(filepath.Dir(profile), 0700); err != nil {
				return err
			}
			return savePrivateFile(profile, []byte(candidate))
		}
		config, err := S.ReadFile(profile)
		if err != nil {
			return fmt.Errorf("чтение системного профиля %s: %w", iface, err)
		}
		if err = z.validateServiceProfile(config); err != nil {
			return err
		}
		if _, code := S.Run(12*time.Second, "", "systemctl", action, "--no-block", unit); code != 0 {
			return fmt.Errorf("systemd отклонил действие для %s", iface)
		}
		Decide("INFO", "Входящий VPN %s — %s", iface, action)
		return nil
	}
	return fmt.Errorf("для этого входа управление из панели не включено")
}
