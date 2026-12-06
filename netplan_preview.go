package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
)

type InterfacePlan struct {
	Interface string   `json:"interface"`
	Parent    string   `json:"parent,omitempty"`
	VLAN      int      `json:"vlan,omitempty"`
	Role      string   `json:"role"`
	Mode      string   `json:"mode"`
	Address   string   `json:"address,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	DNS       []string `json:"dns,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
	IPv6      string   `json:"ipv6"`
}

// JSON is a YAML subset accepted by Netplan. Only the addressed definition
// is generated; no renderer or default routes for other interfaces are set.
func (p InterfacePlan) preview() ([]byte, error) {
	if !extraIfaceName.MatchString(p.Interface) || p.Interface == "lo" {
		return nil, fmt.Errorf("некорректное имя сетевого интерфейса")
	}
	switch p.Role {
	case "wan", "lan", "management", "transit":
	default:
		return nil, fmt.Errorf("неизвестная роль интерфейса")
	}
	options := map[string]any{}
	switch p.IPv6 {
	case "off":
		options["dhcp6"], options["accept-ra"], options["link-local"] = false, false, []string{}
	case "link-local":
		options["dhcp6"], options["accept-ra"], options["link-local"] = false, false, []string{"ipv6"}
	case "auto":
		options["dhcp6"], options["accept-ra"] = true, true
	default:
		return nil, fmt.Errorf("неизвестная политика IPv6")
	}
	if p.MTU != 0 {
		minimum := 576
		if p.IPv6 != "off" {
			minimum = 1280
		}
		if p.MTU < minimum || p.MTU > 9216 {
			return nil, fmt.Errorf("MTU вне допустимого диапазона %d–9216", minimum)
		}
		options["mtu"] = p.MTU
	}
	switch p.Mode {
	case "dhcp":
		if p.Address != "" || p.Gateway != "" {
			return nil, fmt.Errorf("DHCP требует пустых статических полей")
		}
		options["dhcp4"] = true
		if p.Role != "wan" && p.Role != "management" {
			options["dhcp4-overrides"] = map[string]bool{"use-routes": false}
			if p.IPv6 == "auto" {
				options["dhcp6-overrides"] = map[string]bool{"use-routes": false}
			}
		}
	case "static":
		prefix, err := netip.ParsePrefix(p.Address)
		if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("нужен статический IPv4-адрес с префиксом")
		}
		if p.Gateway != "" {
			gateway, err := netip.ParseAddr(p.Gateway)
			if err != nil || !gateway.Is4() || !gateway.IsGlobalUnicast() || !prefix.Contains(gateway) || gateway == prefix.Addr() {
				return nil, fmt.Errorf("шлюз должен находиться в той же подсети и отличаться от адреса интерфейса")
			}
			options["routes"] = []map[string]string{{"to": "default", "via": gateway.String()}}
		}
		options["dhcp4"], options["addresses"] = false, []string{prefix.String()}
	default:
		return nil, fmt.Errorf("нужно выбрать DHCP или статический адрес")
	}
	if len(p.DNS) > 4 {
		return nil, fmt.Errorf("разрешено не больше четырёх DNS-серверов")
	}
	addresses := make([]string, 0, len(p.DNS))
	for _, item := range p.DNS {
		addr, err := netip.ParseAddr(item)
		if err != nil || !addr.IsGlobalUnicast() || addr.Zone() != "" || !addr.Is4() && p.IPv6 != "auto" {
			return nil, fmt.Errorf("некорректный адрес DNS %q", item)
		}
		addresses = append(addresses, addr.String())
	}
	if len(addresses) != 0 {
		options["nameservers"] = map[string][]string{"addresses": addresses}
	}
	network := map[string]any{"version": 2}
	if p.Parent != "" || p.VLAN != 0 {
		if !extraIfaceName.MatchString(p.Parent) || p.Parent == "lo" || p.Parent == p.Interface || p.VLAN < 1 || p.VLAN > 4094 {
			return nil, fmt.Errorf("нужны отдельный родительский интерфейс и номер VLAN 1–4094")
		}
		options["id"], options["link"] = p.VLAN, p.Parent
		network["vlans"] = map[string]any{p.Interface: options}
		network["ethernets"] = map[string]any{p.Parent: map[string]any{}}
	} else {
		network["ethernets"] = map[string]any{p.Interface: options}
	}
	return json.MarshalIndent(map[string]any{"network": network}, "", "  ")
}
