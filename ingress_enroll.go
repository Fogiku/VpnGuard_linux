package main

import (
	"encoding/binary"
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
	Shared    bool   `json:"shared,omitempty"`
}

func enrollmentInterfaces(zones []IngressZone) ([]gatewayInterface, error) {
	interfaces, err := gatewayInventory(zones)
	if err != nil {
		return nil, err
	}
	if Sim {
		interfaces = []gatewayInterface{{Name: "lan0", Up: true}, {Name: "lan1", Up: true},
			{Name: wanIface(), Up: true, Addresses: []string{"192.168.1.50/24"}}}
	}
	providers := egressProviders()
	wan := wanIface()
	if !extraIfaceName.MatchString(wan) || wan == "lo" {
		return nil, errors.New("не удалось определить WAN шлюза")
	}
	for i := range interfaces {
		row := &interfaces[i]
		row.Shared = row.Name == wan && slices.ContainsFunc(row.Addresses, func(raw string) bool {
			prefix, err := netip.ParsePrefix(raw)
			return err == nil && prefix.Addr().Is4() && prefix.Bits() < 32 && privateIngressPrefix(prefix)
		})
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
		return validateIngressInterfaces([]IngressZone{{Interface: row.Name, Shared: row.Shared}}, providers, wan) != nil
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

func enrollIngressPrefix(zones []IngressZone, iface string, prefix netip.Prefix, shared bool) ([]IngressZone, bool) {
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
	return append(zones, IngressZone{Interface: iface, Role: "lan", Shared: shared, Sources: []string{prefix.String()}}), true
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
		index := slices.IndexFunc(interfaces, func(row gatewayInterface) bool { return row.Name == req.Interface && row.Shared == req.Shared })
		if index < 0 {
			return errors.New("выберите доступный интерфейс входа из списка")
		}
		if req.Shared && (req.Type != "device" || !sharedPortContainsDevice(interfaces[index], prefix.Addr())) {
			return errors.New("для общего порта укажите IPv4 устройства из той же подсети, что и шлюз")
		}
		nextZones, changed := enrollIngressPrefix(zones, req.Interface, prefix, req.Shared)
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

func sharedPortContainsDevice(iface gatewayInterface, addr netip.Addr) bool {
	var connected bool
	for _, raw := range iface.Addresses {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if prefix.Addr() == addr {
			return false
		}
		if prefix.Addr().Is4() && prefix.Bits() < 32 && privateIngressPrefix(prefix) && prefix.Contains(addr) {
			network := prefix.Masked().Addr().As4()
			value := addr.As4()
			hostBits := uint(32 - prefix.Bits())
			mask := uint32(1)<<hostBits - 1
			host := binary.BigEndian.Uint32(value[:]) & mask
			if prefix.Bits() == 31 || value != network && host != mask {
				connected = true
			}
		}
	}
	return connected
}
