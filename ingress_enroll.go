package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type ingressEnrollment struct {
	Type      string `json:"type"`
	Interface string `json:"interface"`
	Source    string `json:"source"`
}

func enrollmentInterfaces(zones []IngressZone) ([]gatewayInterface, error) {
	interfaces, err := gatewayInventory(zones)
	if err != nil {
		return nil, err
	}
	if Sim {
		interfaces = []gatewayInterface{{Name: "lan0", Up: true}, {Name: "lan1", Up: true}}
	}
	providers := egressProviders()
	wan := wanIface()
	if !extraIfaceName.MatchString(wan) || wan == "lo" {
		return nil, errors.New("не удалось определить WAN шлюза")
	}
	return slices.DeleteFunc(interfaces, func(row gatewayInterface) bool {
		if row.Name == wgMod.iface() {
			return true
		}
		for _, zone := range zones {
			if zone.Interface == row.Name && zone.Role != "lan" && zone.Role != "transit" {
				return true
			}
		}
		return validateIngressInterfaces([]IngressZone{{Interface: row.Name}}, providers, wan) != nil
	}), nil
}

func (r ingressEnrollment) prefix() (netip.Prefix, error) {
	source := strings.TrimSpace(r.Source)
	switch r.Type {
	case "device":
		addr, err := netip.ParseAddr(source)
		if err == nil && addr.Is4() {
			prefix := netip.PrefixFrom(addr, 32)
			if privateIngressPrefix(prefix) {
				return prefix, nil
			}
		}
		return netip.Prefix{}, errors.New("укажите частный IPv4 устройства, например 192.168.10.50")
	case "network":
		prefix, err := netip.ParsePrefix(source)
		if err == nil && prefix.Addr().Is4() && privateIngressPrefix(prefix) {
			return prefix.Masked(), nil
		}
		return netip.Prefix{}, errors.New("укажите частную IPv4-подсеть, например 192.168.10.0/24")
	default:
		return netip.Prefix{}, errors.New("выберите тип «Устройство» или «Локальная сеть»")
	}
}

func enrollIngressPrefix(zones []IngressZone, iface string, prefix netip.Prefix) ([]IngressZone, bool) {
	for i, zone := range zones {
		if zone.Interface != iface {
			continue
		}
		for _, raw := range zone.Sources {
			old := netip.MustParsePrefix(raw)
			if old.Bits() <= prefix.Bits() && old.Contains(prefix.Addr()) {
				return zones, false
			}
		}
		list := make([]string, 0, len(zone.Sources)+1)
		for _, raw := range zone.Sources {
			if !prefix.Contains(netip.MustParsePrefix(raw).Addr()) {
				list = append(list, raw)
			}
		}
		zones[i].Sources = append(list, prefix.String())
		return zones, true
	}
	return append(zones, IngressZone{Interface: iface, Role: "lan", Sources: []string{prefix.String()}}), true
}

func registerLocalIngress(req ingressEnrollment, requester string) error {
	prefix, err := req.prefix()
	if err != nil {
		return err
	}
	applyMu.Lock()
	defer applyMu.Unlock()

	return routeOperation("добавление локального входа", true, true, func() error {
		zones, err := configuredIngress()
		if err != nil {
			return err
		}
		interfaces, err := enrollmentInterfaces(zones)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(interfaces, func(row gatewayInterface) bool { return row.Name == req.Interface }) {
			return errors.New("выберите доступный интерфейс входа из списка")
		}
		nextZones, changed := enrollIngressPrefix(zones, req.Interface, prefix)
		encoded, err := json.Marshal(nextZones)
		if err != nil {
			return err
		}
		if _, err := parseIngress(string(encoded), wgMod.iface(), wgMod.subnet()); err != nil {
			return err
		}
		rtMu.Lock()
		model := rt
		rtMu.Unlock()
		addr := prefix.Addr().String()
		assign := req.Type == "device" && model.Clients[addr] == ""
		if !changed && !assign {
			return nil
		}
		if assign {
			if len(model.Profiles) == 0 {
				return errors.New("профиль маршрутизации ещё не загружен")
			}
			model.Clients = maps.Clone(model.Clients)
			if model.Clients == nil {
				model.Clients = make(map[string]string)
			}
			model.Clients[addr] = model.Profiles[0].ID
		}
		activeRouteChange.Requester = requester
		change, err := ensureRouteJournal()
		if err != nil {
			return err
		}
		if changed {
			values := map[string]string{ingressConfigKey: string(encoded)}
			if cfg("net.wan", "") == "" {
				detected := wanIface()
				if err := validateIngressInterfaces(nextZones, egressProviders(), detected); err != nil {
					return err
				}
				if err := saveRouteNetworkKey(change, "net.wan"); err != nil {
					return err
				}
				values["net.wan"] = detected
			}
			if !Sim {
				if out, code := run("systemctl", "enable", "vpnguard-ingress-guard.service"); code != 0 {
					return fmt.Errorf("не удалось включить раннюю защиту входов: %s", strings.TrimSpace(out))
				}
				if err := markRouteKernelChange(); err != nil {
					return err
				}
				if out, code := S.Run(10*time.Second, ingressGuardRules(nextZones, wgMod.iface()), "nft", "-f", "-"); code != 0 {
					return fmt.Errorf("не удалось установить защиту входов: %s", strings.TrimSpace(out))
				}
			}
			if err := setConfigValues(values); err != nil {
				return err
			}
		}
		if assign {
			rtMu.Lock()
			rt = model
			rtMu.Unlock()
			if err := saveJSON("routes.json", model); err != nil {
				return err
			}
		}
		if err := applyLocked("добавление локального входа"); err != nil {
			return err
		}
		if changed {
			return markIngressGuardReady()
		}
		return nil
	})
}
