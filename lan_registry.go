package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
)

const maxLANObjects = 512

type lanObject struct {
	Type      string          `json:"type"`
	Interface string          `json:"interface"`
	Name      string          `json:"name,omitempty"`
	Profile   string          `json:"profile,omitempty"`
	Access    string          `json:"access,omitempty"`
	MAC       string          `json:"mac,omitempty"`
	Via       string          `json:"via,omitempty"`
	Country   string          `json:"country,omitempty"`
	DNS       *secureResolver `json:"dns,omitempty"`
	DNSAccess string          `json:"dnsAccess,omitempty"`
}

func lanPrefix(id string) netip.Prefix {
	if ip, err := netip.ParseAddr(id); err == nil && ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	prefix, _ := netip.ParsePrefix(id)
	return prefix
}

func validLANMAC(value string) bool {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != value {
		return false
	}
	return slices.ContainsFunc(mac, func(b byte) bool { return b != 0 })
}

func validateLANObjects(objects map[string]lanObject, profiles map[string]bool) error {
	if len(objects) > maxLANObjects {
		return fmt.Errorf("допустимо до %d явно зарегистрированных объектов LAN", maxLANObjects)
	}
	for id, object := range objects {
		p := lanPrefix(id)
		kindOK := (object.Type == "network" && p.Bits() < 32 && id == p.String()) ||
			((object.Type == "device" || object.Type == "router") && p.Bits() == 32 && id == p.Addr().String())
		if !kindOK || !p.IsValid() || p != p.Masked() || !privateIngressPrefix(p) ||
			!extraIfaceName.MatchString(object.Interface) || object.Interface == "lo" ||
			len(object.Name) > 160 || strings.ContainsFunc(object.Name, unicode.IsControl) {
			return fmt.Errorf("некорректный объект LAN %q", id)
		}
		if object.Profile != "" && !profiles[object.Profile] {
			return fmt.Errorf("%s: неизвестный профиль %q", id, object.Profile)
		}
		if !slices.Contains([]string{"", "allow", "block"}, object.Access) ||
			!slices.Contains([]string{"", "allow", "block"}, object.DNSAccess) {
			return fmt.Errorf("%s: неизвестная политика доступа", id)
		}
		if object.MAC != "" && (object.Type == "network" || object.Via != "" || !validLANMAC(object.MAC)) {
			return fmt.Errorf("%s: MAC можно закрепить только за непосредственно подключённым IPv4", id)
		}
		if object.Via != "" {
			hop := lanPrefix(object.Via)
			if hop.Bits() != 32 || !privateIngressPrefix(hop) || p.Contains(hop.Addr()) || object.Type == "router" {
				return fmt.Errorf("%s: неверный следующий маршрутизатор", id)
			}
		}
		if object.Country != "" && !geoCountry.MatchString(object.Country) {
			return fmt.Errorf("%s: нужен двухбуквенный код страны", id)
		}
		if object.DNS != nil {
			if err := object.DNS.validate(); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
		}
	}
	return nil
}

func lanZoneCovers(zones []IngressZone, iface string, p netip.Prefix) bool {
	for _, zone := range zones {
		if zone.Interface != iface || zone.Role != "lan" && zone.Role != "transit" {
			continue
		}
		for _, raw := range zone.Sources {
			n := lanPrefix(raw)
			if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
				return true
			}
		}
	}
	return false
}

type lanNetwork struct {
	ID     string
	Prefix netip.Prefix
	Object lanObject
}

func registeredLANNetworks(model Routes, zones []IngressZone) []lanNetwork {
	return collectLANPolicies(model, zones, false)
}

func collectLANPolicies(model Routes, zones []IngressZone, includeDevices bool) []lanNetwork {
	var list []lanNetwork
	for id, object := range model.LAN {
		if p := lanPrefix(id); (object.Type == "network" || includeDevices && object.Type == "device") && lanZoneCovers(zones, object.Interface, p) {
			list = append(list, lanNetwork{id, p, object})
		}
	}
	slices.SortFunc(list, func(a, b lanNetwork) int {
		if a.Prefix.Bits() == b.Prefix.Bits() {
			return strings.Compare(a.ID, b.ID)
		}
		return b.Prefix.Bits() - a.Prefix.Bits()
	})
	return list
}

func lanObjectChain(model Routes, zones []IngressZone, ip netip.Addr, iface string) []lanObject {
	if !ip.Is4() || iface == "" {
		return nil
	}
	var candidates []lanObject
	if object, ok := model.LAN[ip.String()]; ok && object.Interface == iface && lanZoneCovers(zones, iface, lanPrefix(ip.String())) {
		candidates = append(candidates, object)
	}
	var matching []lanNetwork
	for id, object := range model.LAN {
		if object.Type != "network" || object.Interface != iface {
			continue
		}
		prefix := lanPrefix(id)
		if prefix.Contains(ip) && lanZoneCovers(zones, iface, prefix) {
			matching = append(matching, lanNetwork{id, prefix, object})
		}
	}
	slices.SortFunc(matching, func(a, b lanNetwork) int { return b.Prefix.Bits() - a.Prefix.Bits() })
	for _, network := range matching {
		candidates = append(candidates, network.Object)
	}
	return candidates
}

func lanProfile(model Routes, zones []IngressZone, ip string) string {
	id, _ := clientProfile(model, zones, ip)
	return id
}

// Report the source from the same lookup used for routing and DNS.
func clientProfile(model Routes, zones []IngressZone, ip string) (id, source string) {
	if object, ok := model.LAN[ip]; ok && object.Profile != "" && lanZoneCovers(zones, object.Interface, lanPrefix(ip)) {
		return object.Profile, "device"
	}
	if model.Clients[ip] != "" {
		return model.profileOf(ip), "device"
	}
	if addr, err := netip.ParseAddr(ip); err == nil {
		chain := lanObjectChain(model, zones, addr, ingressZoneFor(zones, ip))
		for _, object := range chain {
			if object.Profile != "" {
				return object.Profile, "network"
			}
		}
		if len(chain) != 0 && model.Global != nil {
			return globalEgressID, "global"
		}
	}
	return model.profileOf(ip), "default"
}

// An explicit device resolver precedes the legacy per-IP setting. Network
// defaults are consulted only when neither device setting supplies one.
func chooseLANDNS(chain []lanObject, resolver secureResolver, configured bool) (secureResolver, bool, string, string) {
	var access, country string
	for _, object := range chain {
		if object.DNS != nil && (object.Type == "device" || !configured) {
			resolver, configured = *object.DNS, true
		}
		if access == "" {
			access = object.DNSAccess
		}
		if country == "" {
			country = object.Country
		}
	}
	return resolver, configured, access, country
}

func lanDNSCountry(resolver secureResolver, country string) bool {
	proof, ok := geoApproved(&GlobalEgressPolicy{Country: country, Mode: "geo", Order: []string{resolver.Egress}}, time.Now())[resolver.Egress]
	exit := findEgress(resolver.Egress)
	return ok && exit != nil && exit.Exit() != nil && exit.Exit().Iface == proof.Iface
}

func lanGeoEnabled(model Routes) bool {
	for _, object := range model.LAN {
		if object.Country != "" {
			return true
		}
	}
	return false
}
