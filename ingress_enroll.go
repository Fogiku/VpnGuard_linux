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
	Type       string `json:"type"`
	Interface  string `json:"interface"`
	Source     string `json:"source"`
	Shared     bool   `json:"shared,omitempty"`
	Revision   string `json:"revision,omitempty"`
	CreateOnly bool   `json:"createOnly,omitempty"`
}

func enrollmentInterfaces(zones []IngressZone) ([]gatewayInterface, error) {
	interfaces, err := gatewayInventory(zones)
	if err != nil {
		return nil, err
	}
	if Sim {
		interfaces = []gatewayInterface{{Name: "lan0", Up: true, Addresses: []string{"192.168.201.1/24"}}, {Name: "lan1", Up: true, Addresses: []string{"192.168.202.1/24"}},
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
		if row.Name == activeWGInterface() {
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
	case "device", "router":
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

func saveLANEnrollment(req ingressEnrollment, policy *lanObject, requester string) error {
	if req.Type == "router" && policy == nil {
		return errors.New("для регистрации маршрутизатора используйте «Клиенты и сети»")
	}
	prefix, err := req.prefix()
	if err != nil {
		return err
	}
	applyMu.Lock()
	defer applyMu.Unlock()

	return routeOperation("добавление локального входа", true, true, func() error {
		rtMu.Lock()
		model := rt
		rtMu.Unlock()
		// Check under the same network lease as the write, before opening
		// the journal or moving an explicit IP assignment into a LAN object.
		if policy != nil && req.Revision != routeRevision(model) {
			return errStaleRouteEdit
		}
		zones, err := configuredIngress()
		if err != nil {
			return err
		}
		interfaces, err := enrollmentInterfaces(zones)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(interfaces, func(row gatewayInterface) bool { return row.Name == req.Interface })
		if index < 0 {
			return errors.New("этот интерфейс больше недоступен для входа. Обновите список интерфейсов")
		}
		iface := interfaces[index]
		if req.Shared && !iface.Shared {
			return errors.New("выбранный интерфейс больше не является общим портом WAN/LAN. Обновите список")
		}
		var via string
		if policy != nil {
			topo := currentLANTopology(zones)
			var proved bool
			via, proved = topo.path(iface.Name, prefix)
			if !proved || req.Type == "router" && via != "" {
				return fmt.Errorf("%s: для %s нужен явный обратный IPv4-маршрут через этот интерфейс", iface.Name, prefix)
			}
			if policy.MAC != "" && !iface.Ethernet && !Sim {
				return errors.New("этот интерфейс не передаёт Ethernet MAC")
			}
			if req.Type == "router" && !connectedLANPrefix(iface, prefix) {
				return errors.New("маршрутизатор должен быть непосредственно доступен на выбранном интерфейсе")
			}
		} else if iface.Shared {
			if req.Type != "device" {
				return errors.New("для регистрации сети на общем порту используйте «Клиенты и сети»")
			}
			if !sharedPortContainsDevice(iface, prefix.Addr()) && !sharedPortRoutesDevice(iface, prefix.Addr()) {
				return fmt.Errorf("%s: укажите IPv4 устройства в подсети порта или настройте явный обратный IPv4-маршрут к %s через роутер на этом интерфейсе",
					iface.Name, prefix.Addr())
			}
		}
		var changed bool
		nextZones := zones
		if req.Type != "router" {
			nextZones, changed = enrollIngressPrefix(zones, iface.Name, prefix, iface.Shared)
		}
		encoded, err := json.Marshal(nextZones)
		if err != nil {
			return err
		}
		if _, err := parseCurrentIngress(string(encoded)); err != nil {
			return err
		}
		addr := prefix.Addr().String()
		update := policy != nil || req.Type == "device" && model.Clients[addr] == ""
		if !changed && !update {
			return nil
		}
		if policy != nil {
			id := addr
			if req.Type == "network" {
				id = prefix.String()
			}
			object := *policy
			object.Type, object.Interface, object.Via = req.Type, iface.Name, via
			object.Name, object.MAC, object.Country = strings.TrimSpace(object.Name), strings.ToLower(strings.TrimSpace(object.MAC)), strings.ToUpper(strings.TrimSpace(object.Country))
			if old, exists := model.LAN[id]; exists {
				if req.CreateOnly {
					return fmt.Errorf("%s уже зарегистрирован. Измените политику в разделе «Клиенты и сети»", id)
				}
				if old.Interface != iface.Name || old.Type != object.Type {
					return fmt.Errorf("%s уже зарегистрирован как %s на %s", id, old.Type, old.Interface)
				}
			} else if req.CreateOnly && req.Type == "device" && model.Clients[id] != "" {
				return fmt.Errorf("%s уже назначен профиль. Измените политику в разделе «Клиенты и сети»", id)
			}
			model.LAN = maps.Clone(model.LAN)
			if model.LAN == nil {
				model.LAN = make(map[string]lanObject)
			}
			model.LAN[id] = object
			if req.Type == "device" {
				model.Clients = maps.Clone(model.Clients)
				delete(model.Clients, id)
			}
			if err := validateRoutes(&model); err != nil {
				return err
			}
		} else if update {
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
				if err := enableIngressBootGuard("/etc/systemd/system", run); err != nil {
					return fmt.Errorf("не удалось включить раннюю защиту входов: %w", err)
				}
				if err := markRouteKernelChange(); err != nil {
					return err
				}
				if out, code := S.Run(10*time.Second, ingressGuardRules(nextZones, activeWGInterface()), "nft", "-f", "-"); code != 0 {
					return fmt.Errorf("не удалось установить защиту входов: %s", strings.TrimSpace(out))
				}
			}
			if err := setConfigValues(values); err != nil {
				return err
			}
		}
		if update {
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

// A routed device uses the same port for its replies, through a router on
// the connected private subnet. A default route is not proof of this path.
func sharedPortRoutesDevice(iface gatewayInterface, addr netip.Addr) bool {
	for _, raw := range iface.Addresses {
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Contains(addr) {
			return false
		}
	}
	out, _, code := runJSONCommand(2*time.Second, "", "ip", "-4", "-j", "route", "get", "fibmatch", addr.String())
	var routes []struct {
		Destination string `json:"dst"`
		Gateway     string `json:"gateway"`
		Interface   string `json:"dev"`
		Table       string `json:"table"`
		Type        string `json:"type"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &routes) != nil || len(routes) != 1 {
		return false
	}
	route := routes[0]
	if route.Interface != iface.Name || (route.Table != "" && route.Table != "main") || (route.Type != "" && route.Type != "unicast") {
		return false
	}
	dest, err := netip.ParsePrefix(route.Destination)
	if address, hostErr := netip.ParseAddr(route.Destination); err != nil && hostErr == nil {
		dest = netip.PrefixFrom(address, address.BitLen())
	}
	router, err := netip.ParseAddr(route.Gateway)
	return err == nil && dest.IsValid() && privateIngressPrefix(dest) && dest.Contains(addr) &&
		router.Is4() && sharedPortContainsDevice(iface, router)
}
