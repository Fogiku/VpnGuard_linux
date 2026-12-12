package main

import (
	"fmt"
	"net"
	"slices"
)

type gatewayInterface struct {
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Addresses []string `json:"addresses"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Shared    bool     `json:"shared,omitempty"`
	Ethernet  bool     `json:"-"`
}

func moduleRole(m Module, exit *Exit) string {
	switch {
	case m.ID() == "wg" || m.ID() == "olcrtc-server":
		return "ingress"
	case exit != nil:
		return "egress"
	case m.ID() == "dns" || m.ID() == "flows":
		return "traffic"
	default:
		return "system"
	}
}

func gatewayInventory(zones []IngressZone) ([]gatewayInterface, error) {
	if Sim {
		return []gatewayInterface{}, nil
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("чтение сетевых интерфейсов: %w", err)
	}
	role := map[string]string{wanIface(): "wan"}
	if wgEnabled() {
		role[wgMod.iface()] = "wireguard-server"
	}
	for _, zone := range zones {
		role[zone.Interface] = zone.Role
		if zone.Shared {
			role[zone.Interface] = "WAN/LAN"
		}
	}
	rows := make([]gatewayInterface, 0, len(interfaces))
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		row := gatewayInterface{Name: iface.Name, Role: role[iface.Name], MTU: iface.MTU, Up: iface.Flags&net.FlagUp != 0, Ethernet: len(iface.HardwareAddr) == 6}
		if addresses, err := iface.Addrs(); err == nil {
			row.Addresses = make([]string, 0, len(addresses))
			for _, addr := range addresses {
				row.Addresses = append(row.Addresses, addr.String())
			}
			slices.Sort(row.Addresses)
		}
		rows = append(rows, row)
	}
	return rows, nil
}
